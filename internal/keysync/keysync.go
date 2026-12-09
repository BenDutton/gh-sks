// Package keysync refreshes the key cache from GitHub.
package keysync

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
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
	// SettingsPath is the global settings file (gh-sks.conf). A missing
	// file or empty path means built-in defaults.
	SettingsPath string
	Cache        keycache.Cache
	LockPath     string // ignored in dry-run mode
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
// anyone out or retain keys from removed mappings. Preserved keys keep the
// time they were last fetched, so only users fetched in this run are
// refreshed. Keys older than their max_stale are kept but logged; logins
// refuse them.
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
	// When the settings are reloaded before committing, report problems
	// from that read, which is the one applied, so each is logged once.
	reload := !opts.DryRun && opts.CacheLockPath != ""
	var settingsLog *slog.Logger
	if !reload {
		settingsLog = log
	}
	settings := loadSettings(opts.SettingsPath, settingsLog)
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

	if reload {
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
		// Resolve max_stale from the same, current files.
		cfg = latest
		settings = loadSettings(opts.SettingsPath, log)
		active, expiry = activeMappings(latest.Mappings, now, nil)
		active = slices.DeleteFunc(active, func(m config.Mapping) bool {
			_, ok := results[m.GitHubUser]
			return !ok
		})
	}

	pairs := cfg.Pairs()

	// Record the keys cached before this sync replaces them. On the first
	// sync with history enabled (such as right after an upgrade) this seeds
	// the history, so logins with keys it rotates out can still be
	// attributed. Otherwise it records only what changed since the last
	// recording, judged by the old cache: a key that went stale while
	// syncs were stopped ends its period at its cutoff, and a key served
	// again after a hand edit starts one marked as possibly earlier, before
	// this sync's fetch overwrites its sync time. Other periods keep their
	// last sighting: a key this sync finds gone from GitHub was last seen by
	// the previous sync, not now.
	if !opts.DryRun && opts.HistoryPath != "" {
		note := attribution.NoteChanges
		if _, err := os.Lstat(opts.HistoryPath); errors.Is(err, fs.ErrNotExist) {
			note = attribution.SeedHistory
		}
		if err := note(opts.HistoryPath, opts.Cache, historyPolicies(pairs, settings), opts.now()); err != nil {
			log.Warn("Failed to record fingerprint history", "path", opts.HistoryPath, "err", err)
		}
	}

	// Judge cached keys by the time they are written, not when the sync
	// started: fetching can take minutes, and logins already apply the
	// current time.
	commitNow := opts.now()
	userMappings := map[string][]config.Mapping{}
	fetched := map[string]bool{}
	for _, m := range active {
		fetched[m.GitHubUser] = true
		userMappings[m.LinuxUser] = append(userMappings[m.LinuxUser], m)
	}

	var errs []error
	for _, gh := range slices.Sorted(maps.Keys(fetched)) {
		if err := results[gh].err; err != nil && !errors.Is(err, github.ErrNotFound) {
			errs = append(errs, fmt.Errorf("github %s: %w", gh, err))
		}
	}

	var updated, unchanged, removed, failed int
	for _, name := range slices.Sorted(maps.Keys(userMappings)) {
		mappings := userMappings[name]
		l := log.With("linux_user", name)

		var hadFailure bool
		for _, m := range mappings {
			if err := results[m.GitHubUser].err; err != nil && !errors.Is(err, github.ErrNotFound) {
				hadFailure = true
				break
			}
		}

		var cachedByUser map[string][]keycache.Entry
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
			// Preserving keys means rebuilding every grant from the cache,
			// withheld conflicts included. If the file is damaged, some of
			// them can't be known: a rebuild could drop the record that
			// keeps a conflicting key withheld, and keeping the file as it
			// is would keep grants the config has since removed or
			// tightened. Neither can be done safely, so clear the entry.
			// The Linux user's GitHub logins stop until a sync reaches
			// GitHub for all of its mappings and rebuilds it.
			if !keycache.Clean(have) {
				failed++
				l.Error("Cached keys are damaged and GitHub is unreachable for some mappings; clearing them until a full sync succeeds")
				errs = append(errs, fmt.Errorf("%s: cached keys are damaged", name))
				if opts.DryRun {
					l.Info("[dry-run] Would clear damaged cached keys")
				} else if _, err := opts.Cache.Write(name, nil); err != nil {
					errs = append(errs, fmt.Errorf("%s: %w", name, err))
				}
				continue
			}
			cachedByUser = parseCachedKeys(have)
		}

		var entries []keycache.Entry
		for _, m := range mappings {
			gh := m.GitHubUser
			r := results[gh]
			exp := expiry[grant{name, gh, m.From}]
			ml := l.With("github_user", gh)
			if m.From != "" {
				ml = ml.With("from", m.From)
			}
			switch {
			case errors.Is(r.err, github.ErrNotFound):
				ml.Warn("GitHub user not found (HTTP 404)")
			case r.err != nil:
				kept := cachedByUser[gh]
				if len(kept) == 0 {
					ml.Error("Failed to fetch keys; no cached keys to keep", "err", r.err)
					break
				}
				// Keys cached before sync times were recorded have none.
				// Start their clock now instead of cutting them off.
				synced := oldestSynced(kept)
				if synced.IsZero() {
					// Use the time of this write, after all fetches,
					// so a slow sync does not eat into the grace.
					synced = commitNow
				}
				limit := pairs.MaxStaleFor(name, gh, settings, commitNow)
				ml.Error("Failed to fetch keys", "last_synced", config.FormatExpiry(synced), "err", r.err)
				// Stale keys stay in the cache with their sync time; logins
				// refuse them. Deleting them here could race an admin
				// raising max_stale (logins read it directly), and would lose
				// keys that a higher limit or the next successful sync would
				// restore.
				switch {
				case limit.Stale(synced, commitNow):
					ml.Error("Cached keys are older than max_stale and are no longer served",
						"last_synced", config.FormatExpiry(synced), "max_stale", limit.String(),
						"cutoff", config.FormatExpiry(synced.Add(limit.Duration())))
				case limit.Enabled() && commitNow.Sub(synced) >= limit.Duration()/2:
					ml.Warn("Keeping cached keys, but they will stop being served at the cutoff unless a sync succeeds",
						"last_synced", config.FormatExpiry(synced), "max_stale", limit.String(),
						"cutoff", config.FormatExpiry(synced.Add(limit.Duration())))
				default:
					ml.Info("Keeping cached keys")
				}
				// Re-tag preserved keys with the current expiration and
				// source restriction so a change takes effect even while
				// GitHub is down, but keep their sync time so the outage
				// does not extend it. This includes keys withheld for a
				// conflict, so a conflict stays detected during an outage.
				for _, e := range kept {
					if e.Synced.IsZero() {
						e.Synced = synced
					}
					entries = append(entries, keycache.Entry{Key: e.Key, GitHubUser: gh, Synced: e.Synced, Expires: exp, From: m.From})
				}
			case len(r.keys) == 0:
				ml.Warn("GitHub user has no public SSH keys")
			default:
				ml.Debug("Fetched keys", "keys", len(r.keys))
				for _, k := range r.keys {
					entries = append(entries, keycache.Entry{Key: k, GitHubUser: gh, Synced: r.at, Expires: exp, From: m.From})
				}
			}
		}
		markConflicts(entries, l)
		keys := make([]string, 0, len(entries))
		for _, e := range entries {
			keys = append(keys, e.String())
		}

		if opts.DryRun {
			if !hadFailure {
				have, _ = opts.Cache.Read(name)
			}
			want := keycache.Render(keys)
			if len(want) > keycache.MaxEntrySize {
				failed++
				l.Error("[dry-run] Cached keys would exceed the size limit; would clear them", "keys", len(keys))
				errs = append(errs, fmt.Errorf("%s: %w", name, keycache.ErrTooLarge))
				continue
			}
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
		if errors.Is(err, keycache.ErrTooLarge) {
			// Keeping the old entry would keep grants the config has
			// since removed or tightened. Clear it instead.
			l.Error("Cached keys would exceed the size limit; clearing them", "keys", len(keys))
			if _, rmErr := opts.Cache.Write(name, nil); rmErr != nil {
				err = errors.Join(err, rmErr)
			}
		}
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
		if err := attribution.RecordHistory(opts.HistoryPath, opts.Cache, historyPolicies(pairs, settings), opts.now()); err != nil {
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

// grant identifies a mapping by its pair and source address restriction.
type grant struct{ linux, gh, from string }

// activeMappings drops expired grants and repeated grants, returning each
// remaining grant once with its effective expiration. When a pair is listed
// more than once with the same source address restriction, the latest
// expiration wins and a non-expiring line wins over any expiring one. Lines
// with different restrictions stay separate grants; markConflicts keeps
// them from widening each other. Skipped grants are logged when log is
// non-nil.
func activeMappings(ms []config.Mapping, now time.Time, log *slog.Logger) ([]config.Mapping, map[grant]time.Time) {
	expiry := map[grant]time.Time{}
	var active []config.Mapping
	for _, m := range ms {
		if m.Expired(now) {
			if log != nil {
				log.Info("Skipping expired mapping", "linux_user", m.LinuxUser, "github_user", m.GitHubUser, "expired", config.FormatExpiry(m.Expires))
			}
			continue
		}
		g := grant{m.LinuxUser, m.GitHubUser, m.From}
		cur, dup := expiry[g]
		switch {
		case !dup:
			active = append(active, m)
			expiry[g] = m.Expires
		case cur.IsZero():
		case m.Expires.IsZero() || m.Expires.After(cur):
			expiry[g] = m.Expires
		}
	}
	return active, expiry
}

// historyPolicies judges cached keys as logins do, so the fingerprint
// history ends a key's period when logins stopped accepting it.
func historyPolicies(pairs config.Pairs, settings config.Settings) attribution.Policies {
	return func(linuxUser, githubUser string, synced, now time.Time) (bool, time.Time) {
		return pairs.ServedUntil(linuxUser, githubUser, synced, settings, now)
	}
}

// loadSettings reads the global settings, falling back to the built-in
// defaults if the file cannot be read in full. Problems are logged when log
// is non-nil.
func loadSettings(path string, log *slog.Logger) config.Settings {
	s, warnings, err := config.LoadSettings(path)
	if err != nil {
		if log != nil {
			log.Warn("Cannot read settings file; using built-in defaults", "path", path, "err", err)
		}
		return config.Settings{}
	}
	if log != nil {
		for _, w := range warnings {
			log.Warn(w, "path", path)
		}
	}
	return s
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

// parseCachedKeys returns the entries in cached data grouped by the GitHub
// user they came from, one per key: a key cached under several source
// restrictions keeps the oldest of their sync times. Keys withheld for a
// conflict are included. Run only calls it on a keycache.Clean file, so
// every line is attributed.
func parseCachedKeys(data []byte) map[string][]keycache.Entry {
	byUser := map[string][]keycache.Entry{}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		e, ok, err := keycache.ParseLine(line)
		if !ok || err != nil {
			continue
		}
		i := slices.IndexFunc(byUser[e.GitHubUser], func(c keycache.Entry) bool { return c.Key == e.Key })
		switch {
		case i < 0:
			byUser[e.GitHubUser] = append(byUser[e.GitHubUser], e)
		case e.Synced.IsZero(), e.Synced.Before(byUser[e.GitHubUser][i].Synced):
			byUser[e.GitHubUser][i].Synced = e.Synced
		}
	}
	return byUser
}

// oldestSynced returns the earliest sync time among entries, or zero if any
// entry has none.
func oldestSynced(entries []keycache.Entry) time.Time {
	var oldest time.Time
	for i, e := range entries {
		if e.Synced.IsZero() {
			return time.Time{}
		}
		if i == 0 || e.Synced.Before(oldest) {
			oldest = e.Synced
		}
	}
	return oldest
}

// markConflicts withholds every entry for a key that one Linux user would
// be granted under different source address restrictions, including no
// restriction at all. sshd accepts a key if any of its lines permits the
// connection, so serving such a key would let the least restrictive grant
// silently widen the others. Withheld entries stay in the cache as comment
// lines that sshd and 'gh-sks keys' ignore, so the conflict is still known
// when a later sync cannot reach GitHub for one of the owners. A warning
// lets the admin make the restrictions agree.
func markConflicts(entries []keycache.Entry, l *slog.Logger) {
	type seen struct {
		from     []string
		ghUsers  []string
		conflict bool
	}
	byKey := map[string]*seen{}
	var order []string
	for _, e := range entries {
		id := keycache.KeyID(e.Key)
		s := byKey[id]
		if s == nil {
			s = &seen{}
			byKey[id] = s
			order = append(order, id)
		}
		if !slices.Contains(s.from, e.From) {
			s.from = append(s.from, e.From)
			s.conflict = len(s.from) > 1
		}
		if !slices.Contains(s.ghUsers, e.GitHubUser) {
			s.ghUsers = append(s.ghUsers, e.GitHubUser)
		}
	}
	for _, id := range order {
		s := byKey[id]
		if !s.conflict {
			continue
		}
		from := make([]string, len(s.from))
		for i, f := range s.from {
			from[i] = f
			if f == "" {
				from[i] = "any"
			}
		}
		l.Warn("Not serving key granted with different source address restrictions; make the from= values of these mappings agree",
			"key", fingerprint(id), "github_users", strings.Join(s.ghUsers, ","), "from", strings.Join(from, " | "))
	}
	for i := range entries {
		entries[i].Withheld = byKey[keycache.KeyID(entries[i].Key)].conflict
	}
}

// fingerprint formats a key ID like ssh-keygen -l does, falling back to the
// key itself when its blob is not valid base64.
func fingerprint(id string) string {
	typ, blob, _ := strings.Cut(id, " ")
	raw, err := base64.StdEncoding.DecodeString(blob)
	if err != nil {
		return id
	}
	sum := sha256.Sum256(raw)
	return typ + " SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}
