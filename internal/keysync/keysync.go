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
	"sync"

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
}

type fetchResult struct {
	keys []string
	err  error
}

type userState struct {
	keys   []string
	failed bool
}

// Run performs one sync. The config is the source of truth: users missing
// from it lose their cached keys. A transient fetch failure leaves that
// user's cached keys untouched so an outage cannot lock anyone out.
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
	for _, line := range cfg.Malformed {
		log.Warn("Skipping malformed config line", "line", line)
	}
	if len(cfg.Mappings) == 0 {
		log.Info("No mappings configured", "config", opts.ConfigPath)
	}

	results := fetchAll(ctx, opts.Fetcher, cfg.Mappings, opts.Concurrency)

	var errs []error
	for _, gh := range slices.Sorted(maps.Keys(results)) {
		if err := results[gh].err; err != nil && !errors.Is(err, github.ErrNotFound) {
			errs = append(errs, fmt.Errorf("github %s: %w", gh, err))
		}
	}

	states := map[string]*userState{}
	seen := map[config.Mapping]bool{}
	for _, m := range cfg.Mappings {
		if seen[m] {
			continue
		}
		seen[m] = true
		st, ok := states[m.LinuxUser]
		if !ok {
			st = &userState{}
			states[m.LinuxUser] = st
		}
		r := results[m.GitHubUser]
		l := log.With("linux_user", m.LinuxUser, "github_user", m.GitHubUser)
		switch {
		case errors.Is(r.err, github.ErrNotFound):
			l.Warn("GitHub user not found (HTTP 404)")
		case r.err != nil:
			l.Error("Failed to fetch keys; keeping cached keys", "err", r.err)
			st.failed = true
		case len(r.keys) == 0:
			l.Warn("GitHub user has no public SSH keys")
		default:
			l.Debug("Fetched keys", "keys", len(r.keys))
			for _, k := range r.keys {
				st.keys = append(st.keys, k+" github:"+m.GitHubUser)
			}
		}
	}

	var updated, unchanged, removed, failed int
	for _, name := range slices.Sorted(maps.Keys(states)) {
		st := states[name]
		l := log.With("linux_user", name)
		if st.failed {
			failed++
			continue
		}
		if opts.DryRun {
			have, _ := opts.Cache.Read(name)
			want := keycache.Render(st.keys)
			if string(have) == string(want) {
				unchanged++
				l.Info("[dry-run] Cached keys unchanged", "keys", len(st.keys))
			} else {
				updated++
				l.Info("[dry-run] Would update cached keys", "keys", len(st.keys))
			}
			for _, k := range st.keys {
				fmt.Fprintf(opts.Out, "  %s\n", k)
			}
			continue
		}
		changed, err := opts.Cache.Write(name, st.keys)
		if err != nil {
			failed++
			l.Error("Failed to update cached keys", "err", err)
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
			continue
		}
		if changed {
			updated++
			l.Info("Updated cached keys", "keys", len(st.keys))
		} else {
			unchanged++
		}
	}

	cached, err := opts.Cache.Users()
	if err != nil {
		errs = append(errs, fmt.Errorf("listing cache: %w", err))
	}
	for _, name := range cached {
		if _, ok := states[name]; ok {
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
