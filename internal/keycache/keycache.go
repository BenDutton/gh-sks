// Package keycache stores each Linux user's synced keys as a file that sshd
// reads at login through AuthorizedKeysCommand.
package keycache

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/BenDutton/gh-sks/internal/atomicfile"
	"github.com/BenDutton/gh-sks/internal/config"
)

// ErrNotRegular means a cache entry is a symlink or other non-regular file.
// Such entries are never read through; Write replaces them.
var ErrNotRegular = errors.New("not a regular file")

// MaxEntrySize bounds a cache entry. GitHub accounts carry a handful of
// keys, so 4 MiB (tens of thousands of keys) is only reached by a damaged
// or planted file.
const MaxEntrySize = 4 << 20

// ErrTooLarge means a cache entry exceeds MaxEntrySize.
var ErrTooLarge = errors.New("larger than 4 MiB")

// ownerPrefix tags each cached key with the GitHub user it came from.
const ownerPrefix = "github:"

// SyncedPrefix introduces the time a cached key was last fetched from GitHub.
const SyncedPrefix = "synced="

// Entry is one parsed cached key line.
type Entry struct {
	Key        string
	GitHubUser string
	// Synced is when the key was last fetched from GitHub. It is zero for
	// lines cached before gh-sks recorded it.
	Synced time.Time
	// Expires is when the grant ends; zero means never.
	Expires time.Time
}

// Line formats a cached key line:
//
//	<key> [synced=<RFC 3339>] github:<user> [expires=<RFC 3339>]
//
// The trailing fields form the key's comment, so sshd ignores them. synced=
// sits before the owner tag so that versions which only know the
// "<key> github:<user> [expires=...]" layout still find the owner and
// expiration in the last two fields and treat synced= as part of the key's
// comment.
func Line(e Entry) string {
	s := e.Key + " "
	if !e.Synced.IsZero() {
		s += SyncedPrefix + config.FormatExpiry(e.Synced) + " "
	}
	s += ownerPrefix + e.GitHubUser
	if !e.Expires.IsZero() {
		s += " " + config.ExpiresPrefix + config.FormatExpiry(e.Expires)
	}
	return s
}

// ParseLine splits a cached key line produced by Line. ok is false when the
// line carries no owner tag. err is non-nil when it carries an expiration or
// sync time that cannot be parsed.
func ParseLine(line string) (e Entry, ok bool, err error) {
	fields := strings.Fields(line)
	n := len(fields)
	if n > 0 {
		if v, found := strings.CutPrefix(fields[n-1], config.ExpiresPrefix); found {
			if e.Expires, err = config.ParseExpiry(v); err != nil {
				return Entry{}, false, err
			}
			n--
		}
	}
	if n < 3 {
		return Entry{Expires: e.Expires}, false, nil
	}
	user, found := strings.CutPrefix(fields[n-1], ownerPrefix)
	if !found || user == "" {
		return Entry{Expires: e.Expires}, false, nil
	}
	n--
	// A key is at least "<type> <base64>", so synced= is only recognised
	// after those two fields.
	if n >= 3 {
		if v, found := strings.CutPrefix(fields[n-1], SyncedPrefix); found {
			if e.Synced, err = config.ParseExpiry(v); err != nil {
				return Entry{}, false, err
			}
			n--
		}
	}
	e.Key = strings.Join(fields[:n], " ")
	e.GitHubUser = strings.ToLower(user)
	return e, true, nil
}

// Policy reports, for keys a GitHub user contributes to the Linux user whose
// cache is being read, whether a grant for them still exists and the
// max_stale that applies.
type Policy func(githubUser string) (limit config.MaxStale, granted bool)

// Active returns the lines of cached data that still authorize logins at
// now. Lines whose expiration has passed, whose grant policy no longer has,
// whose sync time is older than policy's max_stale allows, or which cannot be
// parsed are dropped, so these limits are enforced at login without
// contacting GitHub or waiting for the next sync. A nil policy disables the
// grant and staleness checks.
func Active(data []byte, now time.Time, policy Policy) []byte {
	var out []byte
	for _, line := range strings.SplitAfter(string(data), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		e, ok, err := ParseLine(line)
		if err != nil || (!e.Expires.IsZero() && !now.Before(e.Expires)) {
			continue
		}
		if ok && policy != nil {
			if limit, granted := policy(e.GitHubUser); !granted || limit.Stale(e.Synced, now) {
				continue
			}
		}
		out = append(out, line...)
		if !strings.HasSuffix(line, "\n") {
			out = append(out, '\n')
		}
	}
	return out
}

// SyncTimes returns, for each GitHub user with keys in data, the oldest time
// those keys were synced: the one 'gh-sks keys' judges them by. A zero time
// means some of them predate sync tracking (never stale).
func SyncTimes(data []byte) map[string]time.Time {
	out := map[string]time.Time{}
	for _, line := range strings.Split(string(data), "\n") {
		e, ok, err := ParseLine(line)
		if !ok || err != nil {
			continue
		}
		cur, seen := out[e.GitHubUser]
		switch {
		case !seen, e.Synced.IsZero(), !cur.IsZero() && e.Synced.Before(cur):
			out[e.GitHubUser] = e.Synced
		}
	}
	return out
}

// Cache is a directory with one file per Linux user.
type Cache struct {
	Dir string
	// UID and GID, when >= 0, are applied to files and directories the cache
	// creates. This keeps the cache writable by the service account when an
	// admin runs a sync as root.
	UID, GID int
}

// ValidUser reports whether name is safe to use as a cache file name.
func ValidUser(name string) bool {
	return name != "" && !strings.HasPrefix(name, ".") && !strings.ContainsAny(name, "/\x00")
}

func (c Cache) path(name string) (string, error) {
	if !ValidUser(name) {
		return "", fmt.Errorf("invalid linux username %q", name)
	}
	return filepath.Join(c.Dir, name), nil
}

// Read returns the cached keys for name, or nil if there are none.
func (c Cache) Read(name string) ([]byte, error) {
	if err := checkDir(c.Dir); err != nil {
		return nil, err
	}
	p, err := c.path(name)
	if err != nil {
		return nil, err
	}
	f, err := openEntry(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// Entries live in a service-writable directory, so bound the read: a
	// huge (possibly sparse) file must not exhaust the memory of sshd's
	// AuthorizedKeysCommand or of an admin's 'gh-sks logins'.
	if fi, err := f.Stat(); err == nil && fi.Size() > MaxEntrySize {
		return nil, fmt.Errorf("cache entry %s: %w", p, ErrTooLarge)
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxEntrySize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxEntrySize {
		return nil, fmt.Errorf("cache entry %s: %w", p, ErrTooLarge)
	}
	return b, nil
}

// Render formats keys as authorized_keys content.
func Render(keys []string) []byte {
	if len(keys) == 0 {
		return nil
	}
	return []byte(strings.Join(keys, "\n") + "\n")
}

// Write replaces the cached keys for name. It reports whether the content
// changed. Writing no keys removes the entry.
func (c Cache) Write(name string, keys []string) (bool, error) {
	if err := checkDir(c.Dir); err != nil {
		return false, err
	}
	p, err := c.path(name)
	if err != nil {
		return false, err
	}
	want := Render(keys)
	// Never write what Read would refuse: that would lock everyone out of
	// the account at login. Keep the current entry and report the error.
	if len(want) > MaxEntrySize {
		return false, fmt.Errorf("cache entry %s: %d bytes of keys: %w", p, len(want), ErrTooLarge)
	}
	have, err := c.Read(name)
	switch {
	case errors.Is(err, ErrNotRegular), errors.Is(err, ErrTooLarge):
		// Replace or remove the bogus entry below. Neither the rename nor
		// the unlink follows it.
	case err != nil:
		return false, err
	case string(have) == string(want):
		return false, nil
	}
	if len(want) == 0 {
		return true, c.Remove(name)
	}
	if err := c.ensureDir(); err != nil {
		return false, err
	}
	return true, atomicfile.Write(p, want, 0o644, c.UID, c.GID, (*os.File).Chown)
}

// Remove deletes the entry for name. Missing entries are not an error.
func (c Cache) Remove(name string) error {
	if err := checkDir(c.Dir); err != nil {
		return err
	}
	p, err := c.path(name)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// Users lists users with cached keys.
func (c Cache) Users() ([]string, error) {
	if err := checkDir(c.Dir); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(c.Dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.Type().IsRegular() && ValidUser(e.Name()) {
			names = append(names, e.Name())
		}
	}
	slices.Sort(names)
	return names, nil
}

func (c Cache) ensureDir() error {
	if fi, err := os.Stat(c.Dir); err == nil && fi.IsDir() {
		return nil
	}
	if err := os.MkdirAll(c.Dir, 0o755); err != nil {
		return err
	}
	if c.UID >= 0 && c.GID >= 0 {
		return os.Chown(c.Dir, c.UID, c.GID)
	}
	return nil
}
