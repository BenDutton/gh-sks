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

	"github.com/BenDutton/gh-sks/internal/config"
	"github.com/BenDutton/gh-sks/internal/github"
	"github.com/BenDutton/gh-sks/internal/keycache"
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
	Now           func() time.Time // defaults to time.Now

	// IDChecker confirms that each pinned mapping's GitHub username still
	// belongs to the pinned account. Without one, pinned mappings get no
	// new keys and keep their cached ones.
	IDChecker IDChecker
	// IDStatePath stores the last successful ID check of each username so
	// checks can be spread out. Not written in dry-run mode.
	IDStatePath string
	// IDCheckInterval defaults to DefaultIDCheckInterval.
	IDCheckInterval time.Duration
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
}

// Run performs one sync. The config is the source of truth: mappings missing
// from it lose their cached keys. A transient fetch failure preserves cached
// keys only for the failing configured GitHub user so an outage cannot lock
// anyone out or retain keys from removed mappings.
//
// A mapping pinned to a GitHub user ID only accepts keys while the GitHub
// API confirms, within IDCheckInterval, that its username belongs to that
// account. A confirmed mismatch drops the mapping's keys. When the check
// cannot be made, the mapping is treated like a transient fetch failure:
// cached keys are kept and new ones are not accepted.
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
	if opts.IDCheckInterval <= 0 {
		opts.IDCheckInterval = DefaultIDCheckInterval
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

	cfg, err := config.Load(opts.ConfigPath)
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("config file not found: %s", opts.ConfigPath)
	}
	if err != nil {
		return fmt.Errorf("reading config: %w", err)
	}
	for _, line := range cfg.Malformed {
		log.Warn("Skipping malformed config line", "line", line)
	}
	if len(cfg.Mappings) == 0 {
		log.Info("No mappings configured", "config", opts.ConfigPath)
	}

	// Drop expired grants before fetching so they never reach the cache.
	now := opts.now()
	active, expiry, pinID := activeMappings(cfg.Mappings, now, log)

	var errs []error

	// Confirm which account holds each pinned username.
	pins := map[string][]int64{}
	for _, m := range active {
		switch id := pinID[pair{m.LinuxUser, m.GitHubUser}]; {
		case id == 0:
			log.Warn("Mapping is not pinned to a GitHub user ID; run 'sudo gh-sks pin --all' to pin it",
				"linux_user", m.LinuxUser, "github_user", m.GitHubUser)
		case id > 0 && !slices.Contains(pins[m.GitHubUser], id):
			pins[m.GitHubUser] = append(pins[m.GitHubUser], id)
		}
	}
	idState := loadIDState(opts.IDStatePath, log)
	before := maps.Clone(idState)
	ids, renamed := checkIDs(ctx, opts.IDChecker, pins, idState, now, opts.IDCheckInterval, log)
	if !opts.DryRun && opts.IDStatePath != "" && !maps.EqualFunc(before, idState, sameRecord) {
		if err := saveIDState(opts.IDStatePath, idState, opts.Cache.UID, opts.Cache.GID); err != nil {
			errs = append(errs, fmt.Errorf("saving GitHub user ID state: %w", err))
		}
	}
	for _, gh := range slices.Sorted(maps.Keys(ids)) {
		if err := ids[gh].err; err != nil {
			log.Error("Failed to check GitHub user ID; not accepting new keys for pinned mappings", "github_user", gh, "err", err)
			errs = append(errs, fmt.Errorf("github %s: checking user id: %w", gh, err))
		}
	}

	results := fetchAll(ctx, opts.Fetcher, active, opts.Concurrency)

	if !opts.DryRun && opts.CacheLockPath != "" {
		unlock, err := waitLock(ctx, opts.CacheLockPath, opts.Cache.UID, opts.Cache.GID)
		if err != nil {
			return err
		}
		defer unlock()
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
		active, expiry, pinID = activeMappings(latest.Mappings, now, nil)
		active = slices.DeleteFunc(active, func(m config.Mapping) bool {
			_, ok := results[m.GitHubUser]
			return !ok
		})
	}

	userMappings := map[string][]string{}
	fetched := map[string]bool{}
	for _, m := range active {
		fetched[m.GitHubUser] = true
		userMappings[m.LinuxUser] = append(userMappings[m.LinuxUser], m.GitHubUser)
	}

	for _, gh := range slices.Sorted(maps.Keys(fetched)) {
		if err := results[gh].err; err != nil && !errors.Is(err, github.ErrNotFound) {
			errs = append(errs, fmt.Errorf("github %s: %w", gh, err))
		}
	}

	// Combine each mapping's key fetch with its ID check.
	effective := make(map[pair]fetchResult, len(active))
	for _, m := range active {
		p := pair{m.LinuxUser, m.GitHubUser}
		r := results[m.GitHubUser]
		id := pinID[p]
		ml := log.With("linux_user", m.LinuxUser, "github_user", m.GitHubUser)
		st, checked := ids[m.GitHubUser]
		switch {
		case id == 0:
		case id < 0:
			ml.Error("Mapping is listed with conflicting GitHub user IDs; not syncing its keys. Remove the extra lines or re-run 'sudo gh-sks add'")
			errs = append(errs, fmt.Errorf("%s %s: conflicting github user ids", m.LinuxUser, m.GitHubUser))
			r = fetchResult{err: errIDMismatch}
		case errors.Is(r.err, github.ErrNotFound):
			// GitHub confirmed the name is gone; nothing to keep.
		case !checked:
			// Pinned after this run checked IDs; the next sync checks it.
			r = fetchResult{err: errors.New("github user id not checked yet")}
		case st.err != nil:
			r = fetchResult{err: fmt.Errorf("checking user id: %w", st.err)}
		case st.rec.NotFound:
			r = fetchResult{err: github.ErrNotFound}
		case st.rec.ID != id:
			ml.Error("GitHub username now belongs to a different account; not syncing its keys. If this is expected, re-run 'sudo gh-sks add' to pin the new account",
				"pinned_id", id, "current_id", st.rec.ID)
			errs = append(errs, fmt.Errorf("%s %s: github username belongs to id %d, pinned to %d", m.LinuxUser, m.GitHubUser, st.rec.ID, id))
			r = fetchResult{err: errIDMismatch}
		}
		if id > 0 {
			if login := renamed[id]; login != "" {
				fix := fmt.Sprintf("sudo gh-sks remove %s %s && sudo gh-sks add %s %s", m.LinuxUser, m.GitHubUser, m.LinuxUser, strings.ToLower(login))
				if exp := expiry[p]; !exp.IsZero() {
					fix += " --expires " + config.FormatExpiry(exp)
				}
				ml.Warn("Pinned GitHub account was renamed; update the mapping to restore its access",
					"github_id", id, "new_github_user", login, "fix", fix)
			}
		}
		effective[p] = r
	}

	var updated, unchanged, removed, failed int
	for _, name := range slices.Sorted(maps.Keys(userMappings)) {
		ghUsers := userMappings[name]
		l := log.With("linux_user", name)

		var hadFailure bool
		for _, gh := range ghUsers {
			if err := effective[pair{name, gh}].err; err != nil && !errors.Is(err, github.ErrNotFound) && !errors.Is(err, errIDMismatch) {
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
			r := effective[pair{name, gh}]
			exp := expiry[pair{name, gh}]
			ml := l.With("github_user", gh)
			switch {
			case errors.Is(r.err, errIDMismatch):
				// Logged above.
			case errors.Is(r.err, github.ErrNotFound):
				ml.Warn("GitHub user not found (HTTP 404)")
			case r.err != nil:
				ml.Error("Failed to fetch or verify keys; keeping cached keys", "err", r.err)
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

	if opts.DryRun {
		log.Info("Dry-run complete", "would_update", updated, "unchanged", unchanged, "would_remove", removed, "failed", failed)
	} else {
		log.Info("Sync complete", "updated", updated, "unchanged", unchanged, "removed", removed, "failed", failed)
	}
	return errors.Join(errs...)
}

type pair struct{ linux, gh string }

// activeMappings drops expired grants and repeated pairs, returning each
// remaining pair once with its effective expiration and pinned GitHub user
// ID. When a pair is listed more than once, the latest expiration wins and a
// non-expiring line wins over any expiring one. A pinned line's ID applies
// to the pair; lines pinning different IDs make it ambiguous, marked -1.
// Skipped grants are logged when log is non-nil.
func activeMappings(ms []config.Mapping, now time.Time, log *slog.Logger) ([]config.Mapping, map[pair]time.Time, map[pair]int64) {
	expiry := map[pair]time.Time{}
	pinID := map[pair]int64{}
	var active []config.Mapping
	for _, m := range ms {
		if m.Expired(now) {
			if log != nil {
				log.Info("Skipping expired mapping", "linux_user", m.LinuxUser, "github_user", m.GitHubUser, "expired", config.FormatExpiry(m.Expires))
			}
			continue
		}
		p := pair{m.LinuxUser, m.GitHubUser}
		switch cur := pinID[p]; {
		case cur == 0:
			pinID[p] = m.ID
		case m.ID != 0 && m.ID != cur:
			pinID[p] = -1
		}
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
	return active, expiry, pinID
}

func sameRecord(a, b idRecord) bool {
	return a.ID == b.ID && a.NotFound == b.NotFound && a.ETag == b.ETag && a.Checked.Equal(b.Checked)
}

func fetchAll(ctx context.Context, f Fetcher, mappings []config.Mapping, concurrency int) map[string]fetchResult {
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
			mu.Lock()
			results[gh] = fetchResult{keys: keys, err: err}
			mu.Unlock()
		}(gh)
	}
	wg.Wait()
	return results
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
