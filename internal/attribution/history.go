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
	// MaybeSince, if set, is the earliest the period may have begun: the
	// key was served again (say max_stale was raised) at some time between
	// MaybeSince and FirstSeen that no recording saw.
	MaybeSince time.Time
	LastSeen   time.Time
	// Open is true if the key was still cached at the last recording, so
	// the next recording extends this period rather than starting one.
	Open bool
}

const historyHeader = "# gh-sks fingerprint history: <fingerprint> <linux_user> <github_user> <first_seen|-|maybe_since~first_seen> <last_seen> <open|closed>\n"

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
		var first, maybe time.Time
		if f[3] != "-" {
			firstText := f[3]
			if m, fs, ok := strings.Cut(f[3], "~"); ok {
				if maybe, err = time.Parse(time.RFC3339, m); err != nil {
					continue
				}
				firstText = fs
			}
			if first, err = time.Parse(time.RFC3339, firstText); err != nil {
				continue
			}
		}
		last, err := time.Parse(time.RFC3339, f[4])
		if err != nil {
			continue
		}
		entries = append(entries, HistoryEntry{Fingerprint: fp, LinuxUser: f[1], GitHubUser: strings.ToLower(f[2]), FirstSeen: first.UTC(), MaybeSince: maybe.UTC(), LastSeen: last.UTC(), Open: f[5] == "open"})
	}
	return entries, nil
}

type ownerKey struct{ fp, linux, gh string }

// Policies reports whether logins accept, at now, the keys a GitHub user
// had cached for a Linux user that were last synced at synced, as 'gh-sks
// keys' decides it, and if not, when they stopped (zero if unknown, as when
// the mapping was removed). A key is only owned while it is served: one kept
// past its max_stale, or whose mapping is gone, cannot be used to log in. A
// nil Policies serves every key whose cached grant has not expired.
type Policies func(linuxUser, githubUser string, synced, now time.Time) (served bool, until time.Time)

// serves reports whether logins accept c at now and, if not, when they
// stopped: the earlier of its cached grant's expiration and the end the
// policies give, so a login before then is still attributed to the key.
func (p Policies) serves(c cachedEntry, now time.Time) (served bool, until time.Time) {
	// An expired cached grant is refused at login even if the mapping has
	// since been extended, until a sync rewrites it.
	served = c.expires.IsZero() || now.Before(c.expires)
	if !served {
		until = c.expires
	}
	if p == nil {
		return served, until
	}
	ok, end := p(c.linux, c.github, c.synced, now)
	switch {
	case ok:
	case served:
		served, until = false, end
	case !end.IsZero() && end.Before(until):
		until = end
	}
	return served, until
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

// latestEntries returns, for each owner, the index of its most recent
// period.
func latestEntries(entries []HistoryEntry) map[ownerKey]int {
	latest := map[ownerKey]int{}
	for i, e := range entries {
		k := ownerKey{e.Fingerprint, e.LinuxUser, e.GitHubUser}
		// On a tie (a sync closed one period and opened the next at the
		// same second) the open period is the latest.
		if j, ok := latest[k]; !ok || e.LastSeen.After(entries[j].LastSeen) || (e.LastSeen.Equal(entries[j].LastSeen) && e.Open && !entries[j].Open) {
			latest[k] = i
		}
	}
	return latest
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
// key that is still cached but no longer served ends its period when it
// stopped being served, so a later login is never attributed to it. Periods
// that ended more than HistoryRetention ago are dropped; open periods are
// kept however old their last sighting.
func RecordHistory(path string, cache keycache.Cache, policies Policies, now time.Time) error {
	return recordHistory(path, cache, policies, now, recordAll)
}

// SeedHistory records the keys already in the cache when no history exists
// yet. Their first-seen time is unknown, so it is left unset. Keys no longer
// served (their mapping removed or expired, or past max_stale) are recorded
// as closed periods ending now (or when they stopped being served, if that
// is known), so logins they made before this sync drops them can still be
// attributed.
func SeedHistory(path string, cache keycache.Cache, policies Policies, now time.Time) error {
	return recordHistory(path, cache, policies, now, recordSeed)
}

// NoteChanges records only what changed since the last recording, without
// moving any other period's last sighting: a period whose key is no longer
// served ends when it stopped being served, and a key served with no open
// period (served again after a hand edit raised max_stale, say) starts one
// at now, marked as possibly earlier. Sync calls it before replacing the
// cache, so a key it refreshes or finds gone is judged by the old cache, and
// Add and Remove call it before editing the mapping file.
func NoteChanges(path string, cache keycache.Cache, policies Policies, now time.Time) error {
	return recordHistory(path, cache, policies, now, recordChanges)
}

// NoteEdit records the effect of an edit of the mapping file made at now,
// after NoteChanges recorded the state before it: a key the edit stops
// serving (or revokes from the cache) ends its period now, a key it starts
// serving begins one now, and every other period is left as it was.
func NoteEdit(path string, cache keycache.Cache, policies Policies, now time.Time) error {
	return recordHistory(path, cache, policies, now, recordEdit)
}

type recordMode int

const (
	recordAll recordMode = iota
	recordSeed
	recordChanges
	recordEdit
)

func recordHistory(path string, cache keycache.Cache, policies Policies, now time.Time, mode recordMode) error {
	entries, err := ReadHistory(path)
	// A symlink, special file or oversized file planted at path is
	// replaced, not followed: the atomic rename below swaps the directory
	// entry itself.
	if err != nil && !errors.Is(err, keycache.ErrNotRegular) && !errors.Is(err, ErrHistoryTooLarge) {
		return err
	}
	now = now.UTC().Truncate(time.Second)
	open := openEntries(entries)
	latest := latestEntries(entries)
	cached, err := readCache(cache, policies, now)
	if err != nil {
		return err
	}
	transition := mode == recordChanges || mode == recordEdit
	stillCached := map[int]bool{}
	for _, c := range cached {
		served, until := c.served, c.until
		k := ownerKey{c.fp, c.linux, c.github}
		i, isOpen := open[k]
		switch {
		case !served && isOpen:
			// The period ends when logins stopped accepting the key, which
			// may be after the last recording (at a max_stale cutoff). An
			// edit ends it now: NoteChanges has already ended any period
			// the old file had stopped serving.
			entries[i].LastSeen = endOf(entries[i].LastSeen, until, now)
			if mode == recordEdit {
				entries[i].LastSeen = now
			}
			entries[i].Open = false
			delete(open, k)
		case !served && mode == recordSeed:
			e := HistoryEntry{Fingerprint: c.fp, LinuxUser: c.linux, GitHubUser: c.github, LastSeen: endOf(time.Time{}, until, now)}
			if e.LastSeen.IsZero() {
				e.LastSeen = now
			}
			entries = append(entries, e)
		case !served:
		case isOpen:
			stillCached[i] = true
			if !transition {
				entries[i].LastSeen = now
			}
		default:
			e := HistoryEntry{Fingerprint: c.fp, LinuxUser: c.linux, GitHubUser: c.github, FirstSeen: now, LastSeen: now, Open: true}
			if mode == recordSeed {
				e.FirstSeen = time.Time{}
			} else if j, ok := latest[k]; ok && mode != recordEdit && !c.synced.IsZero() && !c.synced.After(entries[j].LastSeen) {
				// The same keys, cached before the last period ended, are
				// served again: a policy change, at a time between that
				// end and now that no recording saw.
				e.MaybeSince = entries[j].LastSeen
			}
			open[k] = len(entries)
			stillCached[len(entries)] = true
			entries = append(entries, e)
		}
	}
	// Periods of keys no longer in the cache end: at their last sighting
	// for a recording or a sync's NoteChanges (the key may have gone any
	// time since), or now for an edit, which revoked them.
	for _, i := range open {
		if !stillCached[i] {
			entries[i].Open = false
			if mode == recordEdit {
				entries[i].LastSeen = now
			}
		}
	}

	cutoff := now.Add(-HistoryRetention)
	var lines []string
	for _, e := range entries {
		// Only periods that ended are pruned: an open one is still
		// served, however long ago a recording last refreshed it.
		if !e.Open && e.LastSeen.Before(cutoff) {
			continue
		}
		first := "-"
		if !e.FirstSeen.IsZero() {
			first = e.FirstSeen.Format(time.RFC3339)
			if !e.MaybeSince.IsZero() {
				first = e.MaybeSince.Format(time.RFC3339) + "~" + first
			}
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
