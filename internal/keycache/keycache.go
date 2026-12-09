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
	"strconv"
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

// Line formats a cached key line: "<key> github:<user> [expires=<RFC 3339>]".
// The trailing fields form the key's comment, so sshd ignores them.
func Line(key, githubUser string, expires time.Time) string {
	return LineID(key, githubUser, 0, expires)
}

// LineID is Line for a key accepted from the GitHub account with the given
// ID: "<key> github:<user> [id=<n>] [expires=<RFC 3339>]". An id of 0
// records no account.
func LineID(key, githubUser string, id int64, expires time.Time) string {
	s := key + " " + ownerPrefix + githubUser
	if id != 0 {
		s += " " + config.IDPrefix + strconv.FormatInt(id, 10)
	}
	if !expires.IsZero() {
		s += " " + config.ExpiresPrefix + config.FormatExpiry(expires)
	}
	return s
}

// ParseLine splits a cached key line produced by Line or LineID. ok is
// false when the line carries no owner tag. err is non-nil when it carries
// an expiration or account ID that cannot be parsed.
func ParseLine(line string) (key, githubUser string, expires time.Time, ok bool, err error) {
	key, githubUser, _, expires, ok, err = ParseLineID(line)
	return key, githubUser, expires, ok, err
}

// ParseLineID is ParseLine that also returns the account ID the key was
// accepted from, or 0 if the line records none.
func ParseLineID(line string) (key, githubUser string, id int64, expires time.Time, ok bool, err error) {
	fields := strings.Fields(line)
	n := len(fields)
	if n > 0 {
		if v, found := strings.CutPrefix(fields[n-1], config.ExpiresPrefix); found {
			if expires, err = config.ParseExpiry(v); err != nil {
				return "", "", 0, time.Time{}, false, err
			}
			n--
		}
	}
	if n > 0 {
		if v, found := strings.CutPrefix(fields[n-1], config.IDPrefix); found {
			if id, err = config.ParseID(v); err != nil {
				// Fail closed: Active drops the line at login and a
				// revocation removes it.
				return "", "", 0, time.Time{}, false, err
			}
			n--
		}
	}
	if n < 3 {
		return "", "", 0, expires, false, nil
	}
	user, found := strings.CutPrefix(fields[n-1], ownerPrefix)
	if !found || user == "" {
		return "", "", 0, expires, false, nil
	}
	return strings.Join(fields[:n-1], " "), strings.ToLower(user), id, expires, true, nil
}

// Active returns the lines of cached data that still authorize logins at
// now. Lines whose expiration has passed, or cannot be parsed, are dropped,
// so expiry is enforced at login without contacting GitHub or waiting for
// the next sync.
func Active(data []byte, now time.Time) []byte {
	var out []byte
	for _, line := range strings.SplitAfter(string(data), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		_, _, expires, _, err := ParseLine(line)
		if err != nil || (!expires.IsZero() && !now.Before(expires)) {
			continue
		}
		out = append(out, line...)
		if !strings.HasSuffix(line, "\n") {
			out = append(out, '\n')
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
