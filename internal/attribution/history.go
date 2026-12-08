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

// MaxHistorySize bounds how much of the history file is read. At about
// 140 bytes a line it allows over 100,000 entries, far beyond any real
// history, so a larger file is treated as damaged rather than loaded.
const MaxHistorySize = 16 << 20

// ErrHistoryTooLarge means the history file exceeds MaxHistorySize.
var ErrHistoryTooLarge = errors.New("fingerprint history is larger than 16 MiB")

// HistoryEntry records that a key was cached for a Linux and GitHub user
// between FirstSeen and LastSeen. The history lets logins be attributed
// after a key has been removed, and to the owner who had the key at the
// time when a key has moved between GitHub accounts.
type HistoryEntry struct {
	Fingerprint string
	LinuxUser   string
	GitHubUser  string
	// FirstSeen is when a sync first saw the key, or zero if it was already
	// cached when the history began (so the start is unknown).
	FirstSeen time.Time
	LastSeen  time.Time
}

const historyHeader = "# gh-sks fingerprint history: <fingerprint> <linux_user> <github_user> <first_seen|-> <last_seen>\n"

// ReadHistory reads the fingerprint history. A missing file is empty.
// Malformed lines are skipped.
func ReadHistory(path string) ([]HistoryEntry, error) {
	// The history lives in the service-writable state directory, so open it
	// like a cache entry: a planted symlink or FIFO must not make a reader
	// (or a sync holding the cache lock) block on or read another file, and
	// an oversized file must not exhaust memory.
	f, err := keycache.OpenRegular(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading fingerprint history: %w", err)
	}
	defer f.Close()
	if fi, err := f.Stat(); err == nil && fi.Size() > MaxHistorySize {
		return nil, fmt.Errorf("%s: %w", path, ErrHistoryTooLarge)
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxHistorySize+1))
	if err != nil {
		return nil, fmt.Errorf("reading fingerprint history: %w", err)
	}
	if len(data) > MaxHistorySize {
		return nil, fmt.Errorf("%s: %w", path, ErrHistoryTooLarge)
	}
	var out []HistoryEntry
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) != 5 || strings.HasPrefix(f[0], "#") {
			continue
		}
		fp, ok := NormalizeFingerprint(f[0])
		if !ok || !keycache.ValidUser(f[1]) || f[2] == "" {
			continue
		}
		var first time.Time
		if f[3] != "-" {
			if first, err = time.Parse(time.RFC3339, f[3]); err != nil {
				continue
			}
		}
		last, err := time.Parse(time.RFC3339, f[4])
		if err != nil {
			continue
		}
		out = append(out, HistoryEntry{Fingerprint: fp, LinuxUser: f[1], GitHubUser: strings.ToLower(f[2]), FirstSeen: first.UTC(), LastSeen: last.UTC()})
	}
	return out, nil
}

// RecordHistory marks every key now in the cache as seen at now (and first
// seen at now if it is new), drops entries not seen within
// HistoryRetention, and rewrites the history file with the cache's
// ownership.
func RecordHistory(path string, cache keycache.Cache, now time.Time) error {
	return recordHistory(path, cache, now, false)
}

// SeedHistory records the keys already in the cache when no history exists
// yet. Their first-seen time is unknown, so it is left unset.
func SeedHistory(path string, cache keycache.Cache, now time.Time) error {
	return recordHistory(path, cache, now, true)
}

func recordHistory(path string, cache keycache.Cache, now time.Time, seed bool) error {
	hist, err := ReadHistory(path)
	// A symlink, special file or oversized file planted at path is
	// replaced, not followed: the atomic rename below swaps the directory
	// entry itself.
	if err != nil && !errors.Is(err, keycache.ErrNotRegular) && !errors.Is(err, ErrHistoryTooLarge) {
		return err
	}
	now = now.UTC().Truncate(time.Second)
	type key struct{ fp, linux, gh string }
	type span struct{ first, last time.Time }
	merged := map[key]span{}
	for _, h := range hist {
		k := key{h.Fingerprint, h.LinuxUser, h.GitHubUser}
		cur, ok := merged[k]
		if !ok {
			merged[k] = span{h.FirstSeen, h.LastSeen}
			continue
		}
		// An unknown (zero) first-seen time is the earliest possible one.
		if h.FirstSeen.Before(cur.first) {
			cur.first = h.FirstSeen
		}
		if h.LastSeen.After(cur.last) {
			cur.last = h.LastSeen
		}
		merged[k] = cur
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
			k := key{e.fp, name, e.github}
			cur, ok := merged[k]
			if !ok {
				cur.first = now
				if seed {
					cur.first = time.Time{}
				}
			}
			cur.last = now
			merged[k] = cur
		}
	}

	cutoff := now.Add(-HistoryRetention)
	var lines []string
	for k, sp := range merged {
		if sp.last.Before(cutoff) {
			continue
		}
		first := "-"
		if !sp.first.IsZero() {
			first = sp.first.Format(time.RFC3339)
		}
		lines = append(lines, fmt.Sprintf("%s %s %s %s %s", k.fp, k.linux, k.gh, first, sp.last.Format(time.RFC3339)))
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
