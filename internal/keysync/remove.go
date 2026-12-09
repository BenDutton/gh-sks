package keysync

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/BenDutton/gh-sks/internal/attribution"
	"github.com/BenDutton/gh-sks/internal/config"
	"github.com/BenDutton/gh-sks/internal/keycache"
)

// RemoveOptions configures Remove and Add.
type RemoveOptions struct {
	ConfigPath    string
	Cache         keycache.Cache
	CacheLockPath string // see Options.CacheLockPath
	// HistoryPath, if set and the history exists, is updated after the
	// keys are revoked so their ownership period ends now. Otherwise a
	// re-add synced before the next scheduled sync would extend the old
	// period across the time access was revoked.
	HistoryPath string
	// SettingsPath is the global settings file, read with the config to
	// judge which cached keys the history counts as served.
	SettingsPath string
	Logger       *slog.Logger
	// AsCacheOwner, when set, runs fn with the credentials of the account
	// that owns the cache. Remove uses it for everything that touches the
	// cache directory (taking the lock and rewriting the entry) so a root
	// caller never follows links planted in that service-writable tree.
	// The config edit runs outside it, with the caller's credentials.
	AsCacheOwner func(fn func() error) error
}

// RevokeError reports that a mapping was removed from the config but its
// cached keys could not be revoked. Access remains until the cache is fixed
// or a later sync succeeds.
type RevokeError struct {
	Mapping config.Mapping
	Err     error
}

func (e *RevokeError) Error() string {
	return fmt.Sprintf("mapping %s removed from config, but revoking its cached keys failed: %v", e.Mapping, e.Err)
}

func (e *RevokeError) Unwrap() error { return e.Err }

// Remove deletes m from the config and immediately revokes the GitHub user's
// cached keys for that Linux user, leaving keys from other mappings in place.
// It never contacts GitHub. Both steps happen under the cache lock, so a
// concurrent sync either commits before Remove (and its keys are then
// revoked) or after it (and sees the mapping is gone).
//
// It returns false, with no error, if the mapping was not configured. A
// failure after the config was updated is returned as a *RevokeError.
func Remove(ctx context.Context, opts RemoveOptions, m config.Mapping) (bool, error) {
	asOwner := opts.asOwner()
	unlock, err := opts.lock(ctx)
	if err != nil {
		return false, err
	}
	defer unlock()

	opts.updateHistory(attribution.NoteChanges)
	removed, err := config.Remove(opts.ConfigPath, m)
	if err != nil || !removed {
		return false, err
	}
	if err := asOwner(func() error { return revoke(opts.Cache, m) }); err != nil {
		return true, &RevokeError{Mapping: m, Err: err}
	}
	opts.updateHistory(attribution.NoteEdit)
	return true, nil
}

// updateHistory applies record to the fingerprint history, if it exists,
// judging cached keys by the mapping file as it stands. Remove and Add call
// it with NoteChanges before editing the mapping file, so keys the old file
// had stopped serving end their periods when they stopped rather than
// later, and with NoteEdit after, so the history sees the moment a change
// revokes, restores or tightens a key instead of the next sync. Neither
// moves the last sighting of keys the edit does not affect: an edit fetches
// nothing.
//
// Attribution is a convenience: a failure is logged and never undoes or
// hides the edit. A missing history is left for the next sync to seed, so
// cached keys keep an unknown start. If the mapping file cannot be read,
// every key with an unexpired grant counts as served; the next sync
// corrects the history.
func (opts RemoveOptions) updateHistory(record func(string, keycache.Cache, attribution.Policies, time.Time) error) {
	if opts.HistoryPath == "" {
		return
	}
	// The policy files are read with the caller's own access (root for
	// add and remove), as the service account reads them with all of its
	// groups; only the history and cache are touched as the cache owner.
	var policies attribution.Policies
	if cfg, err := config.Load(opts.ConfigPath); err == nil {
		policies = historyPolicies(cfg.Pairs(), loadSettings(opts.SettingsPath, nil))
	}
	err := opts.asOwner()(func() error {
		if _, err := os.Lstat(opts.HistoryPath); err != nil {
			return nil
		}
		return record(opts.HistoryPath, opts.Cache, policies, time.Now())
	})
	if err != nil && opts.Logger != nil {
		opts.Logger.Warn("Failed to update fingerprint history", "path", opts.HistoryPath, "err", err)
	}
}

// revoke drops m.GitHubUser's keys from m.LinuxUser's cache entry.
func revoke(c keycache.Cache, m config.Mapping) error {
	data, err := c.Read(m.LinuxUser)
	if errors.Is(err, keycache.ErrNotRegular) {
		// Never read through a planted link; drop the entry outright. Other
		// mappings' keys return on the next sync.
		return c.Remove(m.LinuxUser)
	}
	if err != nil {
		return err
	}
	gh := strings.ToLower(m.GitHubUser)
	var keep []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// Drop the removed user's lines, withheld and damaged ones
		// included. Keep everyone else's as they are: a damaged line
		// never authorizes a login, but it may still hold back a
		// withheld key at login, so it must not vanish here.
		if _, owner, ok := keycache.Owner(line); ok && owner == gh {
			continue
		}
		keep = append(keep, line)
	}
	_, err = c.Write(m.LinuxUser, keep)
	return err
}

func (opts RemoveOptions) asOwner() func(fn func() error) error {
	if opts.AsCacheOwner != nil {
		return opts.AsCacheOwner
	}
	return func(fn func() error) error { return fn() }
}

// lock takes the cache lock, as the cache owner, if one is configured.
func (opts RemoveOptions) lock(ctx context.Context) (func(), error) {
	if opts.CacheLockPath == "" {
		return func() {}, nil
	}
	var unlock func()
	err := opts.asOwner()(func() error {
		var err error
		unlock, err = waitLock(ctx, opts.CacheLockPath, opts.Cache.UID, opts.Cache.GID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return unlock, nil
}

// Add adds or updates m in the config under the cache lock. A sync commits
// its cache under that lock after re-reading the config, so it can never
// apply an expiration or max_stale that Add has just replaced, for example
// deleting keys under a 1d limit an admin has just changed to off.
func Add(ctx context.Context, opts RemoveOptions, m config.Mapping) (config.AddResult, error) {
	unlock, err := opts.lock(ctx)
	if err != nil {
		return config.Unchanged, err
	}
	defer unlock()
	opts.updateHistory(attribution.NoteChanges)
	res, err := config.Add(opts.ConfigPath, m)
	if err == nil && res != config.Unchanged {
		opts.updateHistory(attribution.NoteEdit)
	}
	return res, err
}
