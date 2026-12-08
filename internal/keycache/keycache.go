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

	"github.com/BenDutton/gh-sks/internal/atomicfile"
)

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

// KeysByGitHubUser groups cached authorized_keys lines by the GitHub user
// recorded in their trailing "github:<user>" comment. Lines without that
// comment are ignored. GitHub usernames are lowercased.
func KeysByGitHubUser(data []byte) map[string][]string {
	byUser := map[string][]string{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if user, ok := keyOwner(line); ok {
			byUser[user] = append(byUser[user], line)
		}
	}
	return byUser
}

func keyOwner(line string) (string, bool) {
	fields := strings.Fields(line)
	if len(fields) < 3 {
		return "", false
	}
	user, ok := strings.CutPrefix(fields[len(fields)-1], "github:")
	if !ok || user == "" {
		return "", false
	}
	return strings.ToLower(user), true
}
