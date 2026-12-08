// Package keycache stores each Linux user's synced keys as a file that sshd
// reads at login through AuthorizedKeysCommand.
package keycache

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/BenDutton/gh-sks/internal/atomicfile"
	"github.com/BenDutton/gh-sks/internal/config"
)

// ownerPrefix tags each cached key with the GitHub user it came from.
const ownerPrefix = "github:"

// fromOption is the OpenSSH key option that limits a key to source addresses.
const fromOption = "from="

// Entry is one cached key and the grant that authorizes it.
type Entry struct {
	Key        string    // the bare public key, e.g. "ssh-ed25519 AAAA..."
	GitHubUser string    // the GitHub user the key came from
	Expires    time.Time // zero when the grant does not expire
	From       string    // canonical source address list; empty for any address
}

// String formats e as a cached key line:
// "[from="<addresses>"] <key> github:<user> [expires=<RFC 3339>]".
//
// The source restriction is written as a leading OpenSSH key option, so
// sshd enforces it on the line exactly as cached, including by older
// gh-sks versions that serve the cache without understanding it. The
// trailing fields form the key's comment, so sshd ignores them.
func (e Entry) String() string {
	s := e.Key + " " + ownerPrefix + e.GitHubUser
	if e.From != "" {
		s = fromOption + `"` + e.From + `" ` + s
	}
	if !e.Expires.IsZero() {
		s += " " + config.ExpiresPrefix + config.FormatExpiry(e.Expires)
	}
	return s
}

// Line formats a cached key line without a source address restriction.
func Line(key, githubUser string, expires time.Time) string {
	return Entry{Key: key, GitHubUser: githubUser, Expires: expires}.String()
}

// ParseLine splits a cached key line produced by Entry.String. ok is false
// when the line carries no owner tag. err is non-nil when it carries an
// expiration or source address restriction that cannot be parsed.
func ParseLine(line string) (e Entry, ok bool, err error) {
	fields := strings.Fields(line)
	start, n := 0, len(fields)
	if n > 0 {
		if v, found := strings.CutPrefix(fields[0], fromOption); found {
			inner, opened := strings.CutPrefix(v, `"`)
			inner, closed := strings.CutSuffix(inner, `"`)
			if !opened || !closed {
				return Entry{}, false, fmt.Errorf("malformed from= option %q", fields[0])
			}
			if e.From, err = config.ParseFrom(inner); err != nil {
				return Entry{}, false, err
			}
			start = 1
		}
	}
	if n > start {
		if v, found := strings.CutPrefix(fields[n-1], config.ExpiresPrefix); found {
			if e.Expires, err = config.ParseExpiry(v); err != nil {
				return Entry{}, false, err
			}
			n--
		}
	}
	if n-start < 3 {
		return e, false, nil
	}
	user, found := strings.CutPrefix(fields[n-1], ownerPrefix)
	if !found || user == "" {
		return e, false, nil
	}
	e.Key = strings.Join(fields[start:n-1], " ")
	e.GitHubUser = strings.ToLower(user)
	return e, true, nil
}

// Active returns the lines of cached data that still authorize logins at
// now. Lines whose expiration has passed, or whose expiration or source
// address restriction cannot be parsed, are dropped, so expiry is enforced
// at login without contacting GitHub or waiting for the next sync and a
// damaged restriction never turns into unrestricted access.
func Active(data []byte, now time.Time) []byte {
	var out []byte
	for _, line := range strings.SplitAfter(string(data), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		e, _, err := ParseLine(line)
		if err != nil || (!e.Expires.IsZero() && !now.Before(e.Expires)) {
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
	b, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return b, err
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
	have, err := c.Read(name)
	if err != nil {
		return false, err
	}
	if string(have) == string(want) {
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
