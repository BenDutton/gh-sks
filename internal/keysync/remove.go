package keysync

import (
	"context"
	"fmt"
	"strings"

	"github.com/BenDutton/gh-sks/internal/config"
	"github.com/BenDutton/gh-sks/internal/keycache"
)

// RemoveOptions configures Remove.
type RemoveOptions struct {
	ConfigPath    string
	Cache         keycache.Cache
	CacheLockPath string // see Options.CacheLockPath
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
	if opts.CacheLockPath != "" {
		unlock, err := waitLock(ctx, opts.CacheLockPath, opts.Cache.UID, opts.Cache.GID)
		if err != nil {
			return false, err
		}
		defer unlock()
	}

	removed, err := config.Remove(opts.ConfigPath, m)
	if err != nil || !removed {
		return false, err
	}
	if err := revoke(opts.Cache, m); err != nil {
		return true, &RevokeError{Mapping: m, Err: err}
	}
	return true, nil
}

// revoke drops m.GitHubUser's keys from m.LinuxUser's cache entry.
func revoke(c keycache.Cache, m config.Mapping) error {
	data, err := c.Read(m.LinuxUser)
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
		if owner, ok := cachedKeyOwner(line); ok && owner == gh {
			continue
		}
		keep = append(keep, line)
	}
	_, err = c.Write(m.LinuxUser, keep)
	return err
}
