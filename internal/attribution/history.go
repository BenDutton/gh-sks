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
// continuously from FirstSeen to LastSeen. A key that is removed and later
// added again gets a separate entry for each period, so the gap is never
// attributed to it. The history lets logins be attributed after a key has
// been removed, and to the owner who had the key at the time when a key has
// moved between GitHub accounts.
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

// recordedPrefix marks the line holding when the history was last recorded.
// An entry whose LastSeen equals it was still cached at that point.
const recordedPrefix = "# recorded="

// ReadHistory reads the fingerprint history. A missing file is empty.
// Malformed lines are skipped.
func ReadHistory(path string) ([]HistoryEntry, error) {
	h, _, err := readHistory(path)
	return h, err
}

func readHistory(path string) (entries []HistoryEntry, recorded time.Time, err error) {
	// The history lives in the service-writable state directory, so open it
	// like a cache entry: a planted symlink or FIFO must not make a reader
	// (or a sync holding the cache lock) block on or read another file, and
	// an oversized file must not exhaust memory.
	f, err := keycache.OpenRegular(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, time.Time{}, nil
	}
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("reading fingerprint history: %w", err)
	}
	defer f.Close()
	if fi, err := f.Stat(); err == nil && fi.Size() > MaxHistorySize {
		return nil, time.Time{}, fmt.Errorf("%s: %w", path, ErrHistoryTooLarge)
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxHistorySize+1))
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("reading fingerprint history: %w", err)
	}
	if len(data) > MaxHistorySize {
		return nil, time.Time{}, fmt.Errorf("%s: %w", path, ErrHistoryTooLarge)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(line, recordedPrefix); ok {
			if t, err := time.Parse(time.RFC3339, strings.TrimSpace(v)); err == nil {
				recorded = t.UTC()
			}
			continue
		}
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
		entries = append(entries, HistoryEntry{Fingerprint: fp, LinuxUser: f[1], GitHubUser: strings.ToLower(f[2]), FirstSeen: first.UTC(), LastSeen: last.UTC()})
	}
	return entries, recorded, nil
}

type ownerKey struct{ fp, linux, gh string }

// openEntries returns, for each owner, the index of the entry that was
// still cached when the history was last recorded.
func openEntries(entries []HistoryEntry, recorded time.Time) map[ownerKey]int {
	open := map[ownerKey]int{}
	if recorded.IsZero() {
		return open
	}
	for i, e := range entries {
		if e.LastSeen.Equal(recorded) {
			open[ownerKey{e.Fingerprint, e.LinuxUser, e.GitHubUser}] = i
		}
	}
	return open
}

// RecordHistory notes that every key now in the cache was seen at now: an
// owner that was cached at the previous recording has its period extended,
// and any other starts a new period. Periods that ended more than
// HistoryRetention ago are dropped.
func RecordHistory(path string, cache keycache.Cache, now time.Time) error {
	return recordHistory(path, cache, now, false)
}

// SeedHistory records the keys already in the cache when no history exists
// yet. Their first-seen time is unknown, so it is left unset.
func SeedHistory(path string, cache keycache.Cache, now time.Time) error {
	return recordHistory(path, cache, now, true)
}

func recordHistory(path string, cache keycache.Cache, now time.Time, seed bool) error {
	entries, recorded, err := readHistory(path)
	// A symlink, special file or oversized file planted at path is
	// replaced, not followed: the atomic rename below swaps the directory
	// entry itself.
	if err != nil && !errors.Is(err, keycache.ErrNotRegular) && !errors.Is(err, ErrHistoryTooLarge) {
		return err
	}
	now = now.UTC().Truncate(time.Second)
	open := openEntries(entries, recorded)
	cached, err := readCache(cache)
	if err != nil {
		return err
	}
	for _, c := range cached {
		k := ownerKey{c.fp, c.linux, c.github}
		if i, ok := open[k]; ok {
			entries[i].LastSeen = now
			continue
		}
		e := HistoryEntry{Fingerprint: c.fp, LinuxUser: c.linux, GitHubUser: c.github, FirstSeen: now, LastSeen: now}
		if seed {
			e.FirstSeen = time.Time{}
		}
		open[k] = len(entries)
		entries = append(entries, e)
	}

	cutoff := now.Add(-HistoryRetention)
	var lines []string
	for _, e := range entries {
		if e.LastSeen.Before(cutoff) {
			continue
		}
		first := "-"
		if !e.FirstSeen.IsZero() {
			first = e.FirstSeen.Format(time.RFC3339)
		}
		lines = append(lines, fmt.Sprintf("%s %s %s %s %s", e.Fingerprint, e.LinuxUser, e.GitHubUser, first, e.LastSeen.Format(time.RFC3339)))
	}
	slices.Sort(lines)
	lines = slices.Compact(lines)
	var b strings.Builder
	b.WriteString(historyHeader)
	b.WriteString(recordedPrefix + now.Format(time.RFC3339) + "\n")
	for _, l := range lines {
		b.WriteString(l)
		b.WriteByte('\n')
	}
	return atomicfile.Write(path, []byte(b.String()), 0o644, cache.UID, cache.GID, (*os.File).Chown)
}
