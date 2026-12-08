package attribution

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/BenDutton/gh-sks/internal/atomicfile"
	"github.com/BenDutton/gh-sks/internal/keycache"
)

// HistoryRetention is how long a fingerprint stays in the history after a
// sync last saw it in the cache.
const HistoryRetention = 180 * 24 * time.Hour

// HistoryEntry records that a key was cached for a Linux and GitHub user.
// The history lets logins be attributed after a key has been removed.
type HistoryEntry struct {
	Fingerprint string
	LinuxUser   string
	GitHubUser  string
	LastSeen    time.Time
}

const historyHeader = "# gh-sks fingerprint history: <fingerprint> <linux_user> <github_user> <last_seen>\n"

// ReadHistory reads the fingerprint history. A missing file is empty.
// Malformed lines are skipped.
func ReadHistory(path string) ([]HistoryEntry, error) {
	// The history lives in the service-writable state directory, so open it
	// like a cache entry: a planted symlink or FIFO must not make a reader
	// (or a sync holding the cache lock) block on or read another file.
	f, err := keycache.OpenRegular(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading fingerprint history: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, fmt.Errorf("reading fingerprint history: %w", err)
	}
	var out []HistoryEntry
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) != 4 || strings.HasPrefix(f[0], "#") {
			continue
		}
		fp, ok := NormalizeFingerprint(f[0])
		if !ok || !keycache.ValidUser(f[1]) || f[2] == "" {
			continue
		}
		seen, err := time.Parse(time.RFC3339, f[3])
		if err != nil {
			continue
		}
		out = append(out, HistoryEntry{Fingerprint: fp, LinuxUser: f[1], GitHubUser: strings.ToLower(f[2]), LastSeen: seen.UTC()})
	}
	return out, nil
}

// RecordHistory marks every key now in the cache as seen at now, drops
// entries not seen within HistoryRetention, and rewrites the history file
// with the cache's ownership.
func RecordHistory(path string, cache keycache.Cache, now time.Time) error {
	hist, err := ReadHistory(path)
	// A symlink or special file planted at path is replaced, not followed:
	// the atomic rename below swaps the directory entry itself.
	if err != nil && !errors.Is(err, keycache.ErrNotRegular) {
		return err
	}
	now = now.UTC().Truncate(time.Second)
	type key struct{ fp, linux, gh string }
	merged := map[key]time.Time{}
	for _, h := range hist {
		k := key{h.Fingerprint, h.LinuxUser, h.GitHubUser}
		if h.LastSeen.After(merged[k]) {
			merged[k] = h.LastSeen
		}
	}
	users, err := cache.Users()
	if err != nil {
		return err
	}
	for _, name := range users {
		data, err := cache.Read(name)
		if err != nil {
			return err
		}
		for _, e := range cachedEntries(name, data) {
			merged[key{e.fp, name, e.github}] = now
		}
	}

	cutoff := now.Add(-HistoryRetention)
	var lines []string
	for k, seen := range merged {
		if seen.Before(cutoff) {
			continue
		}
		lines = append(lines, fmt.Sprintf("%s %s %s %s", k.fp, k.linux, k.gh, seen.Format(time.RFC3339)))
	}
	slices.Sort(lines)
	var b strings.Builder
	b.WriteString(historyHeader)
	for _, l := range lines {
		b.WriteString(l)
		b.WriteByte('\n')
	}
	return atomicfile.Write(path, []byte(b.String()), 0o644, cache.UID, cache.GID, (*os.File).Chown)
}
