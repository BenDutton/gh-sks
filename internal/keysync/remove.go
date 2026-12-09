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

// RemoveOptions configures Remove.
type RemoveOptions struct {
	ConfigPath    string
	Cache         keycache.Cache
	CacheLockPath string // see Options.CacheLockPath
	// HistoryPath, if set and the history exists, is updated after the
	// keys are revoked so their ownership period ends now. Otherwise a
	// re-add synced before the next scheduled sync would extend the old
	// period across the time access was revoked.
	HistoryPath string
	Logger      *slog.Logger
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
	asOwner := opts.AsCacheOwner
	if asOwner == nil {
		asOwner = func(fn func() error) error { return fn() }
	}
	if opts.CacheLockPath != "" {
		var unlock func()
		err := asOwner(func() error {
			var err error
			unlock, err = waitLock(ctx, opts.CacheLockPath, opts.Cache.UID, opts.Cache.GID)
			return err
		})
		if err != nil {
			return false, err
		}
		defer unlock()
	}

	removed, err := config.Remove(opts.ConfigPath, m)
	if err != nil || !removed {
		return false, err
	}
	if err := asOwner(func() error { return revoke(opts.Cache, m) }); err != nil {
		return true, &RevokeError{Mapping: m, Err: err}
	}
	if opts.HistoryPath != "" {
		// Attribution is a convenience: a failure here must not undo or
		// hide a successful revocation. A missing history is left for the
		// next sync to seed, so cached keys keep an unknown start.
		err := asOwner(func() error {
			if _, err := os.Lstat(opts.HistoryPath); err != nil {
				return nil
			}
			return attribution.RecordHistory(opts.HistoryPath, opts.Cache, time.Now())
		})
		if err != nil && opts.Logger != nil {
			opts.Logger.Warn("Failed to update fingerprint history", "path", opts.HistoryPath, "err", err)
		}
	}
	return true, nil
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

// RevokeOtherAccounts drops m.GitHubUser's cached keys for m.LinuxUser that
// were not accepted for the account m is pinned to: keys tagged with
// another ID and untagged keys accepted before the mapping was pinned. 'add
// --repin' uses it when the pin moves to a different account, so the
// previous account loses access even while later fetches fail. Keys already
// accepted for m.ID stay.
func RevokeOtherAccounts(c keycache.Cache, m config.Mapping) error {
	data, err := c.Read(m.LinuxUser)
	if errors.Is(err, keycache.ErrNotRegular) {
		return c.Remove(m.LinuxUser)
	}
	if err != nil || data == nil {
		return err
	}
	gh := strings.ToLower(m.GitHubUser)
	var keep []string
	changed := false
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		e, ok, err := keycache.ParseLine(line)
		if err != nil || (ok && e.GitHubUser == gh && e.ID != m.ID) {
			changed = true
			continue
		}
		keep = append(keep, line)
	}
	if !changed {
		return nil
	}
	_, err = c.Write(m.LinuxUser, keep)
	return err
}
