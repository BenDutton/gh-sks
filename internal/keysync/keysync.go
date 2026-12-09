// Package keysync refreshes the key cache from GitHub.
package keysync

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/BenDutton/gh-sks/internal/attribution"
	"github.com/BenDutton/gh-sks/internal/config"
	"github.com/BenDutton/gh-sks/internal/github"
	"github.com/BenDutton/gh-sks/internal/keycache"
	"github.com/BenDutton/gh-sks/internal/syncstate"
)

// ErrLocked means another sync is already running.
var ErrLocked = errors.New("another gh-sks sync is already in progress")

// Fetcher returns a GitHub user's public keys. It returns
// github.ErrNotFound for a confirmed missing user; any other error is
// treated as transient.
type Fetcher interface {
	Keys(ctx context.Context, githubUser string) ([]string, error)
}

// Options configures a sync run.
type Options struct {
	ConfigPath string
	Cache      keycache.Cache
	LockPath   string // ignored in dry-run mode
	// HistoryPath, if set, is the fingerprint history file updated after
	// each sync so past logins can be attributed after a key is removed.
	// Ignored in dry-run mode.
	HistoryPath string
	// CacheLockPath, when set, serialises cache writes with Remove. The
	// sync holds it only while committing, after keys have been fetched,
	// and re-reads the config under it so a mapping removed mid-sync is
	// never written back. Ignored in dry-run mode.
	CacheLockPath string
	DryRun        bool
	Fetcher       Fetcher
	Logger        *slog.Logger
	Out           io.Writer // dry-run key listings
	Concurrency   int
	// StatePath, when set, records fetch outcomes for 'gh-sks status'.
	// It is ignored in dry-run mode.
	StatePath string
	Now       func() time.Time // defaults to time.Now
}

func (o Options) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

type fetchResult struct {
	keys []string
	err  error
	at   time.Time // when this request completed
}

// Run performs one sync. The config is the source of truth: mappings missing
// from it lose their cached keys. A transient fetch failure preserves cached
// keys only for the failing configured GitHub user so an outage cannot lock
// anyone out or retain keys from removed mappings.
func Run(ctx context.Context, opts Options) error {
	log := opts.Logger
	if log == nil {
		log = slog.Default()
	}
	if opts.Out == nil {
		opts.Out = os.Stdout
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = 4
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}

	if opts.DryRun {
		log.Info("Dry-run mode: no files will be modified")
	} else if opts.LockPath != "" {
		unlock, err := acquireLock(opts.LockPath, opts.Cache.UID, opts.Cache.GID)
		if err != nil {
			return err
		}
		defer unlock()
	}

	if opts.DryRun || opts.StatePath == "" {
		return run(ctx, opts, log, nil)
	}
	st, err := syncstate.LoadForUpdate(opts.StatePath)
	if err != nil {
		log.Warn("Ignoring unreadable sync state; fetch history starts over", "path", opts.StatePath, "err", err)
	}
	rec := &recorder{opts: opts, log: log, st: st, started: opts.Now().UTC()}
	runErr := run(ctx, opts, log, rec)
	rec.save(runErr) // no-op if run already saved under the cache lock
	return runErr
}

// recorder writes the sync state file once per run. 'gh-sks status' reads
// the state file and caches under a shared cache lock, so a run that commits
// caches saves its state before releasing that lock; the two then always
// describe the same run.
type recorder struct {
	opts    Options
	log     *slog.Logger
	st      *syncstate.State
	started time.Time
	saved   bool
}

func (r *recorder) save(runErr error) {
	if r == nil || r.saved {
		return
	}
	r.saved = true
	finished := r.opts.Now().UTC()
	r.st.LastRun = &syncstate.Run{Started: r.started, Finished: finished}
	if runErr != nil {
		r.st.LastRun.Errors = strings.Split(runErr.Error(), "\n")
	} else {
		r.st.LastSuccessfulRun = &finished
	}
	if err := syncstate.Save(r.opts.StatePath, r.st, r.opts.Cache.UID, r.opts.Cache.GID); err != nil {
		r.log.Warn("Failed to record sync state; 'gh-sks status' may be out of date", "path", r.opts.StatePath, "err", err)
	}
}

// run performs the sync. When rec is non-nil, fetch outcomes are recorded.
func run(ctx context.Context, opts Options, log *slog.Logger, rec *recorder) (retErr error) {
	cfg, err := config.Load(opts.ConfigPath)
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("config file not found: %s", opts.ConfigPath)
	}
	if err != nil {
		return fmt.Errorf("reading config: %w", err)
	}
	for _, bad := range cfg.Malformed {
		log.Warn("Skipping malformed config line", "line", bad.Line, "text", bad.Text, "err", bad.Err)
	}
	if len(cfg.Mappings) == 0 {
		log.Info("No mappings configured", "config", opts.ConfigPath)
	}

	// Drop expired grants before fetching so they never reach the cache.
	now := opts.now()
	active, expiry := activeMappings(cfg.Mappings, now, log)

	results := fetchAll(ctx, opts.Fetcher, active, opts.Concurrency, opts.Now)
	if rec != nil {
		record(rec.st, results, cfg.Mappings)
	}

	if !opts.DryRun && opts.CacheLockPath != "" {
		unlock, err := waitLock(ctx, opts.CacheLockPath, opts.Cache.UID, opts.Cache.GID)
		if err != nil {
			return err
		}
		defer unlock()
		// Deferred after unlock, so it runs first: the state is saved while
		// the cache lock is still held.
		defer func() { rec.save(retErr) }()
		// The config may have changed while keys were being fetched. Commit
		// only what it says now, so a concurrent 'gh-sks remove' cannot be
		// undone and a changed expiration is honoured. Pairs whose GitHub
		// user was not fetched by this run are picked up by the next sync.
		latest, err := config.Load(opts.ConfigPath)
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("config file not found: %s", opts.ConfigPath)
		}
		if err != nil {
			return fmt.Errorf("reading config: %w", err)
		}
		active, expiry = activeMappings(latest.Mappings, now, nil)
		active = slices.DeleteFunc(active, func(m config.Mapping) bool {
			_, ok := results[m.GitHubUser]
			return !ok
		})
	}

	// On the first sync with history enabled (such as right after an
	// upgrade), record the keys already cached before this sync replaces
	// them, so logins with keys it rotates out can still be attributed.
	if !opts.DryRun && opts.HistoryPath != "" {
		if _, err := os.Lstat(opts.HistoryPath); errors.Is(err, fs.ErrNotExist) {
			if err := attribution.SeedHistory(opts.HistoryPath, opts.Cache, opts.now()); err != nil {
				log.Warn("Failed to record fingerprint history", "path", opts.HistoryPath, "err", err)
			}
		}
	}

	userMappings := map[string][]string{}
	fetched := map[string]bool{}
	for _, m := range active {
		fetched[m.GitHubUser] = true
		userMappings[m.LinuxUser] = append(userMappings[m.LinuxUser], m.GitHubUser)
	}

	var errs []error
	for _, gh := range slices.Sorted(maps.Keys(fetched)) {
		if err := results[gh].err; err != nil && !errors.Is(err, github.ErrNotFound) {
			errs = append(errs, fmt.Errorf("github %s: %w", gh, err))
		}
	}

	var updated, unchanged, removed, failed int
	for _, name := range slices.Sorted(maps.Keys(userMappings)) {
		ghUsers := userMappings[name]
		l := log.With("linux_user", name)

		var hadFailure bool
		for _, gh := range ghUsers {
			if err := results[gh].err; err != nil && !errors.Is(err, github.ErrNotFound) {
				hadFailure = true
				break
			}
		}

		var cachedByUser map[string][]string
		var have []byte
		if hadFailure {
			var err error
			have, err = opts.Cache.Read(name)
			if err != nil {
				failed++
				l.Error("Failed to read cached keys", "err", err)
				errs = append(errs, fmt.Errorf("%s: %w", name, err))
				continue
			}
			cachedByUser = parseCachedKeys(have)
		}

		var keys []string
		for _, gh := range ghUsers {
			r := results[gh]
			exp := expiry[pair{name, gh}]
			ml := l.With("github_user", gh)
			switch {
			case errors.Is(r.err, github.ErrNotFound):
				ml.Warn("GitHub user not found (HTTP 404)")
			case r.err != nil:
				ml.Error("Failed to fetch keys; keeping cached keys", "err", r.err)
				// Re-tag preserved keys with the current expiration so a
				// changed expiry takes effect even while GitHub is down.
				for _, k := range cachedByUser[gh] {
					keys = append(keys, keycache.Line(k, gh, exp))
				}
			case len(r.keys) == 0:
				ml.Warn("GitHub user has no public SSH keys")
			default:
				ml.Debug("Fetched keys", "keys", len(r.keys))
				for _, k := range r.keys {
					keys = append(keys, keycache.Line(k, gh, exp))
				}
			}
		}

		if opts.DryRun {
			if !hadFailure {
				have, _ = opts.Cache.Read(name)
			}
			want := keycache.Render(keys)
			if string(have) == string(want) {
				if !hadFailure {
					unchanged++
				}
				l.Info("[dry-run] Cached keys unchanged", "keys", len(keys))
			} else {
				updated++
				l.Info("[dry-run] Would update cached keys", "keys", len(keys))
			}
			if hadFailure {
				failed++
			}
			for _, k := range keys {
				fmt.Fprintf(opts.Out, "  %s\n", k)
			}
			continue
		}
		changed, err := opts.Cache.Write(name, keys)
		if err != nil {
			failed++
			l.Error("Failed to update cached keys", "err", err)
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
			continue
		}
		if changed {
			updated++
			l.Info("Updated cached keys", "keys", len(keys))
		} else if !hadFailure {
			unchanged++
		}
		if hadFailure {
			failed++
		}
	}

	cached, err := opts.Cache.Users()
	if err != nil {
		errs = append(errs, fmt.Errorf("listing cache: %w", err))
	}
	for _, name := range cached {
		if _, ok := userMappings[name]; ok {
			continue
		}
		l := log.With("linux_user", name)
		if opts.DryRun {
			removed++
			l.Info("[dry-run] Would remove cached keys for unmapped user")
			continue
		}
		if err := opts.Cache.Remove(name); err != nil {
			failed++
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
			continue
		}
		removed++
		l.Info("Removed cached keys for unmapped user")
	}

	if !opts.DryRun && opts.HistoryPath != "" {
		// Attribution is a convenience: failing to record it must not fail
		// the sync that keeps logins working.
		if err := attribution.RecordHistory(opts.HistoryPath, opts.Cache, opts.now()); err != nil {
			log.Warn("Failed to update fingerprint history", "path", opts.HistoryPath, "err", err)
		}
	}

	if opts.DryRun {
		log.Info("Dry-run complete", "would_update", updated, "unchanged", unchanged, "would_remove", removed, "failed", failed)
	} else {
		log.Info("Sync complete", "updated", updated, "unchanged", unchanged, "removed", removed, "failed", failed)
	}
	return errors.Join(errs...)
}

type pair struct{ linux, gh string }

// activeMappings drops expired grants and repeated pairs, returning each
// remaining pair once with its effective expiration. When a pair is listed
// more than once, the latest expiration wins and a non-expiring line wins
// over any expiring one. Skipped grants are logged when log is non-nil.
func activeMappings(ms []config.Mapping, now time.Time, log *slog.Logger) ([]config.Mapping, map[pair]time.Time) {
	expiry := map[pair]time.Time{}
	var active []config.Mapping
	for _, m := range ms {
		if m.Expired(now) {
			if log != nil {
				log.Info("Skipping expired mapping", "linux_user", m.LinuxUser, "github_user", m.GitHubUser, "expired", config.FormatExpiry(m.Expires))
			}
			continue
		}
		p := pair{m.LinuxUser, m.GitHubUser}
		cur, dup := expiry[p]
		switch {
		case !dup:
			active = append(active, m)
			expiry[p] = m.Expires
		case cur.IsZero():
		case m.Expires.IsZero() || m.Expires.After(cur):
			expiry[p] = m.Expires
		}
	}
	return active, expiry
}

func fetchAll(ctx context.Context, f Fetcher, mappings []config.Mapping, concurrency int, now func() time.Time) map[string]fetchResult {
	var users []string
	seen := make(map[string]bool, len(mappings))
	for _, m := range mappings {
		if !seen[m.GitHubUser] {
			seen[m.GitHubUser] = true
			users = append(users, m.GitHubUser)
		}
	}

	results := make(map[string]fetchResult, len(users))
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, concurrency)
	for _, gh := range users {
		wg.Add(1)
		go func(gh string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			keys, err := f.Keys(ctx, gh)
			at := now().UTC()
			mu.Lock()
			results[gh] = fetchResult{keys: keys, err: err, at: at}
			mu.Unlock()
		}(gh)
	}
	wg.Wait()
	return results
}

// record stores fetch outcomes, each dated when its own request completed,
// and forgets GitHub users no longer configured.
func record(st *syncstate.State, results map[string]fetchResult, configured []config.Mapping) {
	// Keep history for every configured GitHub user, including those whose
	// grants have all expired and so were not fetched: status still shows
	// their last successful fetch. Only removed mappings are forgotten.
	keep := make(map[string]bool, len(configured))
	for _, m := range configured {
		keep[m.GitHubUser] = true
	}
	for gh, r := range results {
		keep[gh] = true
		switch {
		case errors.Is(r.err, github.ErrNotFound):
			st.Record(gh, r.at, syncstate.ResultNotFound, 0, nil)
		case r.err != nil:
			st.Record(gh, r.at, syncstate.ResultError, 0, r.err)
		case len(r.keys) == 0:
			st.Record(gh, r.at, syncstate.ResultNoKeys, 0, nil)
		default:
			st.Record(gh, r.at, syncstate.ResultOK, len(r.keys), nil)
		}
	}
	st.Retain(keep)
}

// parseCachedKeys returns the bare keys in cached data grouped by the GitHub
// user they came from. Lines with an unparseable expiration are dropped.
func parseCachedKeys(data []byte) map[string][]string {
	byUser := map[string][]string{}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if key, user, _, ok, err := keycache.ParseLine(line); ok && err == nil {
			byUser[user] = append(byUser[user], key)
		}
	}
	return byUser
}
