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
	// Open is true if the key was still cached at the last recording, so
	// the next recording extends this period rather than starting one.
	Open bool
}

const historyHeader = "# gh-sks fingerprint history: <fingerprint> <linux_user> <github_user> <first_seen|-> <last_seen> <open|closed>\n"

// ReadHistory reads the fingerprint history. A missing file is empty.
// Malformed lines are skipped.
func ReadHistory(path string) (entries []HistoryEntry, err error) {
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
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) != 6 || strings.HasPrefix(f[0], "#") || (f[5] != "open" && f[5] != "closed") {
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
		entries = append(entries, HistoryEntry{Fingerprint: fp, LinuxUser: f[1], GitHubUser: strings.ToLower(f[2]), FirstSeen: first.UTC(), LastSeen: last.UTC(), Open: f[5] == "open"})
	}
	return entries, nil
}

type ownerKey struct{ fp, linux, gh string }

// Policies gives each Linux user's login policy, as 'gh-sks keys' applies
// it. A key cached for a Linux user is only owned while its policy serves
// it: a key kept past its max_stale, or whose mapping is gone, cannot be
// used to log in. A nil Policies, or a nil policy, serves every key.
type Policies func(linuxUser string) keycache.Policy

// serves reports whether logins accept c at now. For a key they refuse
// because its grant expired or it passed max_stale, until is when that
// happened, so a login made before it is still attributed to the key; it
// is zero when the end is not known (the mapping was removed).
func (p Policies) serves(c cachedEntry, now time.Time) (served bool, until time.Time) {
	// An expired cached grant is refused at login even if the mapping has
	// since been extended, until a sync rewrites it.
	if !c.expires.IsZero() && !now.Before(c.expires) {
		return false, c.expires
	}
	if p == nil {
		return true, time.Time{}
	}
	policy := p(c.linux)
	if policy == nil {
		return true, time.Time{}
	}
	limit, granted := policy(c.github)
	switch {
	case !granted:
		return false, time.Time{}
	case limit.Stale(c.synced, now):
		return false, c.synced.Add(limit.Duration())
	}
	return true, time.Time{}
}

// endOf returns when a period that was last seen served at last ended,
// given the end of service until that serves reported (zero if unknown).
func endOf(last, until, now time.Time) time.Time {
	if until.After(now) {
		until = now
	}
	if until.After(last) {
		return until.UTC().Truncate(time.Second)
	}
	return last
}

// openEntries returns, for each owner, the index of its open period, if any.
func openEntries(entries []HistoryEntry) map[ownerKey]int {
	open := map[ownerKey]int{}
	for i, e := range entries {
		if e.Open {
			open[ownerKey{e.Fingerprint, e.LinuxUser, e.GitHubUser}] = i
		}
	}
	return open
}

// RecordHistory notes that every key now in the cache and served by
// policies was seen at now: an owner that was served at the previous
// recording has its period extended, and any other starts a new period. A
// key that is still cached but no longer served ends its period, so a login
// is never attributed to it. Periods that ended more than HistoryRetention
// ago are dropped.
func RecordHistory(path string, cache keycache.Cache, policies Policies, now time.Time) error {
	return recordHistory(path, cache, policies, now, false)
}

// SeedHistory records the keys already in the cache when no history exists
// yet. Their first-seen time is unknown, so it is left unset. Keys no longer
// served (their mapping removed or expired, or past max_stale) are recorded
// as closed periods ending now (or when they stopped being served, if that
// is known), so logins they made before this sync drops them can still be
// attributed.
func SeedHistory(path string, cache keycache.Cache, policies Policies, now time.Time) error {
	return recordHistory(path, cache, policies, now, true)
}

func recordHistory(path string, cache keycache.Cache, policies Policies, now time.Time, seed bool) error {
	entries, err := ReadHistory(path)
	// A symlink, special file or oversized file planted at path is
	// replaced, not followed: the atomic rename below swaps the directory
	// entry itself.
	if err != nil && !errors.Is(err, keycache.ErrNotRegular) && !errors.Is(err, ErrHistoryTooLarge) {
		return err
	}
	now = now.UTC().Truncate(time.Second)
	open := openEntries(entries)
	cached, err := readCache(cache)
	if err != nil {
		return err
	}
	// Every period closes unless its key is still cached and served now.
	for i := range entries {
		entries[i].Open = false
	}
	for _, c := range cached {
		served, until := policies.serves(c, now)
		k := ownerKey{c.fp, c.linux, c.github}
		if !served {
			// The period ends when logins stopped accepting the key, which
			// may be after the last recording (at a max_stale cutoff).
			if i, ok := open[k]; ok {
				entries[i].LastSeen = endOf(entries[i].LastSeen, until, now)
				delete(open, k)
				continue
			}
			if !seed {
				continue
			}
		}
		if i, ok := open[k]; ok {
			entries[i].LastSeen = now
			entries[i].Open = true
			continue
		}
		e := HistoryEntry{Fingerprint: c.fp, LinuxUser: c.linux, GitHubUser: c.github, FirstSeen: now, LastSeen: now, Open: served}
		if !served && !until.IsZero() && until.Before(now) {
			e.LastSeen = until.UTC().Truncate(time.Second)
		}
		if seed {
			e.FirstSeen = time.Time{}
		}
		if served {
			open[k] = len(entries)
		}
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
		state := "closed"
		if e.Open {
			state = "open"
		}
		lines = append(lines, fmt.Sprintf("%s %s %s %s %s %s", e.Fingerprint, e.LinuxUser, e.GitHubUser, first, e.LastSeen.Format(time.RFC3339), state))
	}
	slices.Sort(lines)
	lines = slices.Compact(lines)
	var b strings.Builder
	b.WriteString(historyHeader)
	for _, l := range lines {
		b.WriteString(l)
		b.WriteByte('\n')
	}
	return atomicfile.Write(path, []byte(b.String()), 0o644, cache.UID, cache.GID, (*os.File).Chown)
}
