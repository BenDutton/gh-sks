// Package keysync refreshes the key cache from GitHub.
package keysync

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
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
	// only, when non-nil, limits the cached keys kept after a failure to
	// these: keys GitHub still lists although the account was not verified.
	only []string
	at   time.Time // when this request completed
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
	active, expiry, pinID := activeMappings(cfg.Mappings, now, log)
	// The pins the keys were fetched and checked for. Only pairs active now
	// are checked, so a pair whose grant is renewed during the sync has no
	// entry here and is treated as unverified rather than accepted on a
	// check made for other mappings.
	fetchPin := map[pair]int64{}
	for _, m := range active {
		p := pair{m.LinuxUser, m.GitHubUser}
		fetchPin[p] = pinID[p]
	}

	var errs []error

	results := fetchAll(ctx, opts.Fetcher, active, opts.Concurrency, opts.Now)
	if rec != nil {
		record(rec.st, results, cfg.Mappings)
	}

	// Confirm which account holds each pinned username. Newly fetched keys
	// that differ from those last accepted for the pinned account always
	// need a fresh check, so a replacement account's keys are never
	// accepted on the strength of an older result.
	want := map[string]idWant{}
	cachedLines := map[string]map[string][]cachedKey{}
	for _, m := range active {
		id := pinID[pair{m.LinuxUser, m.GitHubUser}]
		if id == 0 {
			log.Warn("Mapping is not pinned to a GitHub user ID; run 'sudo gh-sks pin --all' to pin it",
				"linux_user", m.LinuxUser, "github_user", m.GitHubUser)
		}
		if id <= 0 {
			continue
		}
		w := want[m.GitHubUser]
		if !slices.Contains(w.pins, id) {
			w.pins = append(w.pins, id)
		}
		if r := results[m.GitHubUser]; r.err == nil && len(r.keys) > 0 {
			w.verify = true
			lines, ok := cachedLines[m.LinuxUser]
			if !ok {
				data, err := opts.Cache.Read(m.LinuxUser)
				if err != nil {
					data = nil // unknown: force a check
				}
				lines = parseCachedKeys(data)
				cachedLines[m.LinuxUser] = lines
			}
			if !sameKeys(r.keys, acceptedKeys(lines, m.GitHubUser, id)) {
				w.forced = append(w.forced, id)
			}
		}
		want[m.GitHubUser] = w
	}
	idState := loadIDState(opts.IDStatePath, log)
	before := maps.Clone(idState)
	ids, renamed := checkIDs(ctx, opts.IDChecker, want, idState, now, opts.IDCheckInterval, log)
	// saveIDs writes the ID state. With a cache lock it runs under that
	// lock, which 'add --repin' also holds when it clears a username's
	// check: a check cleared since this run loaded the state stays
	// cleared, and this run treats it as unverified rather than reusing it.
	saveIDs := func() {
		if opts.DryRun || opts.IDStatePath == "" {
			return
		}
		changed := !maps.EqualFunc(before, idState, sameRecord)
		if data, err := readIDState(opts.IDStatePath); err == nil {
			var disk idStateFile
			if json.Unmarshal(data, &disk) == nil {
				for name := range before {
					if _, kept := disk.Users[name]; kept {
						continue
					}
					if _, ok := idState[name]; ok {
						delete(idState, name)
						changed = true
					}
					if _, ok := ids[name]; ok {
						err := errors.New("GitHub user ID check cleared by 'gh-sks add --repin' during this sync; the next sync checks it")
						ids[name] = idStatus{err: err}
						errs = append(errs, fmt.Errorf("github %s: %w", name, err))
					}
				}
			}
		}
		if changed {
			if err := saveIDState(opts.IDStatePath, idState, opts.Cache.UID, opts.Cache.GID); err != nil {
				errs = append(errs, fmt.Errorf("saving GitHub user ID state: %w", err))
			}
		}
	}
	for _, gh := range slices.Sorted(maps.Keys(ids)) {
		if err := ids[gh].err; err != nil {
			log.Error("Failed to check GitHub user ID; not accepting new keys for pinned mappings", "github_user", gh, "err", err)
			errs = append(errs, fmt.Errorf("github %s: checking user id: %w", gh, err))
		}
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
		saveIDs()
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
	} else {
		saveIDs()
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

	userMappings := map[string][]config.Mapping{}
	fetched := map[string]bool{}
	for _, m := range active {
		fetched[m.GitHubUser] = true
		userMappings[m.LinuxUser] = append(userMappings[m.LinuxUser], m)
	}

	for _, gh := range slices.Sorted(maps.Keys(fetched)) {
		if err := results[gh].err; err != nil && !errors.Is(err, github.ErrNotFound) {
			errs = append(errs, fmt.Errorf("github %s: %w", gh, err))
		}
	}

	activePair := make(map[pair]bool, len(active))
	for _, m := range active {
		activePair[pair{m.LinuxUser, m.GitHubUser}] = true
	}

	// Combine each mapping's key fetch with its ID check. withheld says
	// why fetched keys were not accepted, for 'gh-sks status'.
	effective := make(map[pair]fetchResult, len(active))
	withheld := map[pair]string{}
	for _, m := range active {
		p := pair{m.LinuxUser, m.GitHubUser}
		if _, done := effective[p]; done {
			// Another grant of the pair, with a different source
			// restriction: the pin and its check are the pair's.
			continue
		}
		r := results[m.GitHubUser]
		id := pinID[p]
		ml := log.With("linux_user", m.LinuxUser, "github_user", m.GitHubUser)
		st, checked := ids[m.GitHubUser]
		known := checked && st.err == nil // a successful check within the interval
		repin, ok := config.KeepGrantCommand(active, m, m.GitHubUser, true)
		if !ok {
			repin = config.MixedFromFix(m)
		}
		switch {
		case id == 0:
		case id < 0:
			ml.Error("Mapping is listed with conflicting GitHub user IDs; not syncing its keys. To pin it to the account that holds the name now, run the fix",
				"fix", repin)
			errs = append(errs, fmt.Errorf("%s %s: conflicting github user ids", m.LinuxUser, m.GitHubUser))
			withheld[p] = "the mapping is pinned to conflicting GitHub user IDs"
			r = fetchResult{err: errIDMismatch}
		case checked && fetchPin[p] != id:
			// Re-pinned while keys were being fetched: the fetch and check
			// were for the old pin, so they neither confirm nor refute the
			// new one. The next sync checks it. A failed fetch (a 404
			// included) is left as it is and handled below.
			withheld[p] = "the pin changed during the sync; the next sync checks it"
			if r.err == nil {
				err := errors.New("pin changed during sync; the next sync checks it")
				errs = append(errs, fmt.Errorf("%s %s: %w", m.LinuxUser, m.GitHubUser, err))
				// Non-nil even when GitHub lists no keys, so every
				// cached key the account removed is dropped.
				r = fetchResult{err: err, only: append([]string{}, r.keys...)}
			}
		case known && !st.rec.NotFound && st.rec.ID != id:
			// Reported even when the keys endpoint says 404: the API has
			// identified the account that holds the name now.
			ml.Error("GitHub username now belongs to a different account; not syncing its keys. If the new account should have access, run the fix",
				"pinned_id", id, "current_id", st.rec.ID, "fix", repin)
			errs = append(errs, fmt.Errorf("%s %s: github username belongs to id %d, pinned to %d", m.LinuxUser, m.GitHubUser, st.rec.ID, id))
			withheld[p] = fmt.Sprintf("the GitHub username now belongs to account %d, but the mapping is pinned to %d", st.rec.ID, id)
			r = fetchResult{err: errIDMismatch}
		case errors.Is(r.err, github.ErrNotFound):
			// GitHub confirmed the name is gone; nothing to keep.
		case known && st.rec.NotFound:
			r = fetchResult{err: github.ErrNotFound}
		case r.err != nil || len(r.keys) == 0:
			// No new keys to accept; cached keys are filtered by ID below.
		case !checked:
			// Pinned after this run checked IDs; the next sync checks it.
			err := errors.New("github user id not checked yet; the next sync checks it")
			errs = append(errs, fmt.Errorf("%s %s: %w", m.LinuxUser, m.GitHubUser, err))
			withheld[p] = "the GitHub user ID was not checked yet; the next sync checks it"
			r = fetchResult{err: err, only: r.keys}
		case st.err != nil:
			// Accept nothing new, but never restore a key the account
			// itself has removed.
			withheld[p] = "the GitHub user ID check failed: " + st.err.Error()
			r = fetchResult{err: fmt.Errorf("checking user id: %w", st.err), only: r.keys}
		}
		if id > 0 {
			// Another mapping's stale name can find the account under
			// this mapping's own name; that needs no update.
			if login := renamed[id]; login != "" && !strings.EqualFold(login, m.GitHubUser) {
				newName := strings.ToLower(login)
				remove := fmt.Sprintf("sudo gh-sks remove %s %s", config.ShellQuote(m.LinuxUser), m.GitHubUser)
				target := pair{m.LinuxUser, newName}
				targetPin, mapped := pinID[target]
				switch {
				case mapped && activePair[target] && targetPin == id:
					// The account already has access under its new name:
					// re-adding it would overwrite that grant's expiration.
					ml.Warn("Pinned GitHub account was renamed and is already mapped under its new name; remove the old mapping",
						"github_id", id, "new_github_user", login, "fix", remove)
				case mapped:
					// The new name has an expired grant or one pinned to
					// another account: no command is safe to suggest blind.
					ml.Warn("Pinned GitHub account was renamed, but its new name already has a mapping for this Linux user that is expired or pinned to another account; review that mapping, then update this one",
						"github_id", id, "new_github_user", login, "new_mapping_github_id", targetPin)
				default:
					// Add first: if the lookup in add fails, the old
					// mapping is still there to retry from.
					fix, ok := config.KeepGrantCommand(active, m, newName, false)
					if ok {
						fix += " && " + remove
					} else {
						fix = config.MixedFromFix(m)
					}
					ml.Warn("Pinned GitHub account was renamed; update the mapping to restore its access",
						"github_id", id, "new_github_user", login, "fix", fix)
				}
			}
		}
		effective[p] = r
	}
	if rec != nil {
		// Only keys GitHub actually listed can be withheld; a failed
		// fetch is already reported as such.
		rec.st.Withheld = nil
		for p, why := range withheld {
			if r := results[p.gh]; r.err == nil && len(r.keys) > 0 {
				rec.st.SetWithheld(p.linux, p.gh, why)
			}
		}
	}

	var updated, unchanged, removed, failed int
	for _, name := range slices.Sorted(maps.Keys(userMappings)) {
		mappings := userMappings[name]
		l := log.With("linux_user", name)

		var hadFailure bool
		for _, m := range mappings {
			if err := effective[pair{name, m.GitHubUser}].err; err != nil && !errors.Is(err, github.ErrNotFound) && !errors.Is(err, errIDMismatch) {
				hadFailure = true
				break
			}
		}

		var cachedByUser map[string][]cachedKey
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
			r := effective[pair{name, gh}]
			exp := expiry[grant{name, gh, m.From}]
			id := max(pinID[pair{name, gh}], 0)
			ml := l.With("github_user", gh)
			if m.From != "" {
				ml = ml.With("from", m.From)
			}
			switch {
			case errors.Is(r.err, errIDMismatch):
				// Logged above.
			case errors.Is(r.err, github.ErrNotFound):
				ml.Warn("GitHub user not found (HTTP 404)")
			case r.err != nil:
				ml.Error("Failed to fetch or verify keys; keeping cached keys", "err", r.err)
				// Re-tag preserved keys with the current expiration and
				// source restriction so a change takes effect even while
				// GitHub is down. This includes keys withheld for a
				// conflict, so a conflict stays detected during an outage.
				// A pinned mapping keeps only keys accepted for its account
				// (or before it was pinned), never a re-pinned account's.
				for _, k := range cachedByUser[gh] {
					if (id == 0 || k.id == 0 || k.id == id) && (r.only == nil || slices.Contains(r.only, k.key)) {
						entries = append(entries, keycache.Entry{Key: k.key, GitHubUser: gh, ID: k.id, Expires: exp, From: m.From})
					}
				}
			case len(r.keys) == 0:
				ml.Warn("GitHub user has no public SSH keys")
			default:
				ml.Debug("Fetched keys", "keys", len(r.keys))
				for _, k := range r.keys {
					entries = append(entries, keycache.Entry{Key: k, GitHubUser: gh, ID: id, Expires: exp, From: m.From})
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

// pair identifies a mapping by its Linux user and GitHub user. A pin, and
// so its ID check, belongs to the pair.
type pair struct{ linux, gh string }

// grant identifies a mapping by its pair and source address restriction.
type grant struct{ linux, gh, from string }

// activeMappings drops expired grants and repeated grants, returning each
// remaining grant once with its effective expiration, and the pinned GitHub
// user ID of each pair. When a pair is listed more than once with the same
// source address restriction, the latest expiration wins and a non-expiring
// line wins over any expiring one. Lines with different restrictions stay
// separate grants; markConflicts keeps them from widening each other. A
// pinned line's ID applies to the pair, even once that line has expired;
// lines pinning different IDs make it ambiguous, marked -1. Skipped grants
// are logged when log is non-nil.
func activeMappings(ms []config.Mapping, now time.Time, log *slog.Logger) ([]config.Mapping, map[grant]time.Time, map[pair]int64) {
	expiry := map[grant]time.Time{}
	// A pin names the account, not a time-limited grant, so it applies to
	// the pair even from an expired line: an unpinned duplicate never
	// outlives its pair's pin.
	pinID := map[pair]int64{}
	for _, m := range ms {
		p := pair{m.LinuxUser, m.GitHubUser}
		switch cur := pinID[p]; {
		case cur == 0:
			pinID[p] = m.ID
		case m.ID != 0 && m.ID != cur:
			pinID[p] = -1
		}
	}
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
	return active, expiry, pinID
}

// ForgetIDCheck drops the stored ID check of githubUser, so the next sync
// checks it again instead of reusing a recent result. 'add --repin' uses it:
// a rejection recorded before the repin must not outlive it, even when the
// pin value itself did not change.
func ForgetIDCheck(path, githubUser string, uid, gid int) error {
	state := loadIDState(path, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if _, ok := state[githubUser]; !ok {
		return nil
	}
	delete(state, githubUser)
	return saveIDState(path, state, uid, gid)
}

// LockCache takes the cache lock that sync holds while it re-reads the
// config and commits the cache. A command that changes pins in the config
// holds it for the write, so a sync never commits keys under a pin that
// changed after it re-read the config. uid and gid own a new lock file.
func LockCache(ctx context.Context, path string, uid, gid int) (func(), error) {
	return waitLock(ctx, path, uid, gid)
}

func sameRecord(a, b idRecord) bool {
	return a.ID == b.ID && a.NotFound == b.NotFound && a.ETag == b.ETag && a.Checked.Equal(b.Checked) && a.Tried.Equal(b.Tried)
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

// cachedKey is a key from the cache and the account ID it was accepted
// from, or 0 if it was accepted before its mapping was pinned.
type cachedKey struct {
	key string
	id  int64
}

// parseCachedKeys returns the bare keys in cached data grouped by the GitHub
// user they came from, with the account ID each was accepted from, without
// their expiration or source restriction. Keys withheld for a conflict are
// included. Lines that cannot be parsed are dropped; Run only preserves keys
// from a keycache.Clean file, so there every line is attributed.
func parseCachedKeys(data []byte) map[string][]cachedKey {
	byUser := map[string][]cachedKey{}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if e, ok, err := keycache.ParseLine(line); ok && err == nil {
			if k := (cachedKey{e.Key, e.ID}); !slices.Contains(byUser[e.GitHubUser], k) {
				byUser[e.GitHubUser] = append(byUser[e.GitHubUser], k)
			}
		}
	}
	return byUser
}

// acceptedKeys returns the cached keys of githubUser accepted for account id.
func acceptedKeys(byUser map[string][]cachedKey, githubUser string, id int64) []string {
	var keys []string
	for _, k := range byUser[githubUser] {
		if k.id == id {
			keys = append(keys, k.key)
		}
	}
	return keys
}

// sameKeys reports whether a and b hold the same set of keys.
func sameKeys(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(slices.Compact(a), slices.Compact(b))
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
