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
	ConfigPath  string
	Cache       keycache.Cache
	LockPath    string // ignored in dry-run mode
	DryRun      bool
	Fetcher     Fetcher
	Logger      *slog.Logger
	Out         io.Writer // dry-run key listings
	Concurrency int
	Now         func() time.Time // defaults to time.Now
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
	for _, bad := range cfg.Malformed {
		log.Warn("Skipping malformed config line", "line", bad.Line, "err", bad.Err)
	}
	if len(cfg.Mappings) == 0 {
		log.Info("No mappings configured", "config", opts.ConfigPath)
	}

	// Drop expired grants before fetching so they never reach the cache.
	// When a pair is listed more than once with the same source address
	// restriction, the latest expiration wins and a non-expiring line wins
	// over any expiring one. Lines with different restrictions stay separate
	// grants; dropConflicts below keeps them from widening each other.
	now := opts.now()
	type grant struct{ linux, gh, from string }
	expiry := map[grant]time.Time{}
	var active []config.Mapping
	for _, m := range cfg.Mappings {
		if m.Expired(now) {
			log.Info("Skipping expired mapping", "linux_user", m.LinuxUser, "github_user", m.GitHubUser, "expired", config.FormatExpiry(m.Expires))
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

	results := fetchAll(ctx, opts.Fetcher, active, opts.Concurrency)

	var errs []error
	for _, gh := range slices.Sorted(maps.Keys(results)) {
		if err := results[gh].err; err != nil && !errors.Is(err, github.ErrNotFound) {
			errs = append(errs, fmt.Errorf("github %s: %w", gh, err))
		}
	}

	userMappings := map[string][]config.Mapping{}
	for _, m := range active {
		userMappings[m.LinuxUser] = append(userMappings[m.LinuxUser], m)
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

		var entries []keycache.Entry
		for _, m := range mappings {
			gh := m.GitHubUser
			r := results[gh]
			exp := expiry[grant{name, gh, m.From}]
			ml := l.With("github_user", gh)
			if m.From != "" {
				ml = ml.With("from", m.From)
			}
			var src []string
			switch {
			case errors.Is(r.err, github.ErrNotFound):
				ml.Warn("GitHub user not found (HTTP 404)")
			case r.err != nil:
				ml.Error("Failed to fetch keys; keeping cached keys", "err", r.err)
				// Re-tag preserved keys with the current expiration and
				// source restriction so a change takes effect even while
				// GitHub is down.
				src = cachedByUser[gh]
			case len(r.keys) == 0:
				ml.Warn("GitHub user has no public SSH keys")
			default:
				ml.Debug("Fetched keys", "keys", len(r.keys))
				src = r.keys
			}
			for _, k := range src {
				entries = append(entries, keycache.Entry{Key: k, GitHubUser: gh, Expires: exp, From: m.From})
			}
		}
		keys := make([]string, 0, len(entries))
		for _, e := range dropConflicts(entries, l) {
			keys = append(keys, e.String())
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
// user they came from, without their expiration or source restriction. Lines
// with an unparseable expiration or restriction are dropped.
func parseCachedKeys(data []byte) map[string][]string {
	byUser := map[string][]string{}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if e, ok, err := keycache.ParseLine(line); ok && err == nil && !slices.Contains(byUser[e.GitHubUser], e.Key) {
			byUser[e.GitHubUser] = append(byUser[e.GitHubUser], e.Key)
		}
	}
	return byUser
}

// dropConflicts removes every entry for a key that one Linux user would be
// granted under different source address restrictions, including no
// restriction at all. sshd accepts a key if any of its lines permits the
// connection, so serving such a key would let the least restrictive grant
// silently widen the others. Dropping it fails closed and logs a warning
// so the admin can make the restrictions agree.
func dropConflicts(entries []keycache.Entry, l *slog.Logger) []keycache.Entry {
	type seen struct {
		from     []string
		ghUsers  []string
		conflict bool
	}
	byKey := map[string]*seen{}
	var order []string
	for _, e := range entries {
		id := keyID(e.Key)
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
	out := entries[:0:0]
	for _, e := range entries {
		if !byKey[keyID(e.Key)].conflict {
			out = append(out, e)
		}
	}
	return out
}

// keyID identifies a public key by its type and base64 blob, ignoring any
// comment, so the same key from different GitHub users compares equal.
func keyID(key string) string {
	f := strings.Fields(key)
	if len(f) > 2 {
		f = f[:2]
	}
	return strings.Join(f, " ")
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
