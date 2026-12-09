package attribution

import (
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/BenDutton/gh-sks/internal/keycache"
)

// Match is one owner of a key fingerprint.
type Match struct {
	LinuxUser  string
	GitHubUser string
	// Expires is the cached grant's expiration (zero if none). Only set
	// for cached matches.
	Expires time.Time
	// Cached is true if the key is in the cache now. Otherwise the match
	// comes from the fingerprint history and the key has since been removed.
	Cached bool
	// Withheld is true for a cached key that 'gh-sks keys' does not serve
	// now because the Linux user is granted it under conflicting from=
	// restrictions.
	Withheld bool
	// Damaged is true for a withheld key whose restrictions no longer
	// conflict: it is held back only because the cache file is damaged,
	// until a sync rewrites it.
	Damaged bool
	// FirstSeen is when a sync first saw the key, or zero if unknown (the
	// key predates the history).
	FirstSeen time.Time
	// LastSeen is when a sync last saw the key in the cache. Only set for
	// history matches.
	LastSeen time.Time
}

// Index maps fingerprints to their owners.
type Index map[string][]Match

// NewIndex builds an index from the cache and, if historyPath is not empty,
// the fingerprint history. For a key still cached, the history supplies
// when its current period began; its earlier periods become history
// matches.
func NewIndex(cache keycache.Cache, historyPath string) (Index, error) {
	return NewIndexAt(cache, historyPath, time.Now())
}

// NewIndexAt is NewIndex with Match.Withheld computed as 'gh-sks keys'
// would serve the cache at now, so a conflict that cleared when one of its
// grants expired is not reported.
func NewIndexAt(cache keycache.Cache, historyPath string, now time.Time) (Index, error) {
	idx := Index{}
	cached, err := readCache(cache, now)
	if err != nil {
		return nil, err
	}
	var entries []HistoryEntry
	if historyPath != "" {
		if entries, err = ReadHistory(historyPath); err != nil {
			return nil, err
		}
	}
	open := openEntries(entries)
	current := map[int]bool{}
	// One owner can hold a key through several cached lines, one per from=
	// restriction. Report it once: served if any line is served, with the
	// latest expiration among the served lines (or all lines, if none is),
	// where no expiration is the latest.
	merged := map[ownerKey]int{} // -> position in idx[fp]
	for _, c := range cached {
		k := ownerKey{c.fp, c.linux, c.github}
		if pos, dup := merged[k]; dup {
			m := &idx[c.fp][pos]
			switch {
			case m.Withheld && !c.withheld:
				m.Withheld, m.Damaged, m.Expires = false, false, c.expires
			case m.Withheld != c.withheld:
			case m.Expires.IsZero():
			case c.expires.IsZero() || c.expires.After(m.Expires):
				// Take the reason along with the expiry it belongs to.
				m.Expires, m.Damaged = c.expires, c.damaged
			}
			continue
		}
		m := Match{LinuxUser: c.linux, GitHubUser: c.github, Expires: c.expires, Cached: true, Withheld: c.withheld, Damaged: c.damaged}
		if i, ok := open[k]; ok {
			m.FirstSeen = entries[i].FirstSeen
			current[i] = true
		}
		merged[k] = len(idx[c.fp])
		idx.add(c.fp, m)
	}
	for i, h := range entries {
		if !current[i] {
			idx.add(h.Fingerprint, Match{LinuxUser: h.LinuxUser, GitHubUser: h.GitHubUser, FirstSeen: h.FirstSeen, LastSeen: h.LastSeen})
		}
	}
	return idx, nil
}

func (idx Index) add(fp string, m Match) {
	idx[fp] = append(idx[fp], m)
}

// Lookup returns the owners of fp, which may be given with or without the
// "SHA256:" prefix. Cached matches come before history matches, and an
// owner's most recent period comes first.
func (idx Index) Lookup(fp string) []Match {
	norm, ok := NormalizeFingerprint(fp)
	if !ok {
		return nil
	}
	out := slices.Clone(idx[norm])
	slices.SortStableFunc(out, func(a, b Match) int {
		switch {
		case a.Cached != b.Cached && a.Cached:
			return -1
		case a.Cached != b.Cached:
			return 1
		case a.LinuxUser != b.LinuxUser:
			return strings.Compare(a.LinuxUser, b.LinuxUser)
		case a.GitHubUser != b.GitHubUser:
			return strings.Compare(a.GitHubUser, b.GitHubUser)
		default: // most recent period first
			return b.LastSeen.Compare(a.LastSeen)
		}
	})
	return out
}

type cachedEntry struct {
	fp       string
	linux    string
	github   string
	expires  time.Time
	withheld bool // not served by 'gh-sks keys' now
	damaged  bool // withheld only because the cache file is damaged
}

// readCache parses every cache entry. Entries that are not regular files
// or are too large are skipped: they cannot be trusted and sshd would not
// accept keys from them either.
func readCache(cache keycache.Cache, now time.Time) ([]cachedEntry, error) {
	users, err := cache.Users()
	if err != nil {
		return nil, err
	}
	var out []cachedEntry
	for _, name := range users {
		data, err := cache.Read(name)
		if errors.Is(err, keycache.ErrNotRegular) || errors.Is(err, keycache.ErrTooLarge) {
			continue
		}
		if err != nil {
			return nil, err
		}
		// What 'gh-sks keys' would serve now. Expired lines are not
		// served either; Match.Expires reports those.
		served := map[[2]string]bool{}
		for _, line := range strings.Split(string(keycache.Active(data, now)), "\n") {
			if e, ok, err := keycache.ParseLine(line); ok && err == nil {
				served[[2]string{keycache.KeyID(e.Key), e.GitHubUser}] = true
			}
		}
		conflicting := keycache.Conflicting(data, now)
		for _, line := range strings.Split(string(data), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			// Withheld keys are attributed too, and marked: 'gh-sks keys'
			// can serve them again at login once their conflict clears.
			e, ok, err := keycache.ParseLine(line)
			if !ok || err != nil {
				continue
			}
			fp, err := Fingerprint(e.Key)
			if err != nil {
				continue
			}
			withheld := !served[[2]string{keycache.KeyID(e.Key), e.GitHubUser}]
			damaged := withheld && e.Withheld && !conflicting[keycache.KeyID(e.Key)]
			out = append(out, cachedEntry{fp: fp, linux: name, github: e.GitHubUser, expires: e.Expires, withheld: withheld, damaged: damaged})
		}
	}
	return out, nil
}

// LookupAt returns who owned fp at time t, such as a login's time, for a
// login to linuxUser. Owners mapped to linuxUser are considered first; other
// accounts' owners only if none of them qualifies. Periods that began after
// t are dropped, so a key that moved between GitHub accounts, or was
// removed and added back, is attributed to whoever had it then. certain is
// false when no period covers t and the result lists only the removed
// owner(s) seen most recently before t: the key may have been removed in
// the gap before the next sync. A zero t returns every owner.
func (idx Index) LookupAt(fp, linuxUser string, t time.Time) (matches []Match, certain bool) {
	all := idx.Lookup(fp)
	same := slices.DeleteFunc(slices.Clone(all), func(m Match) bool { return m.LinuxUser != linuxUser })
	if m, c := rankAt(same, t); len(m) > 0 {
		return m, c
	}
	return rankAt(all, t)
}

func rankAt(all []Match, t time.Time) ([]Match, bool) {
	if t.IsZero() {
		return all, true
	}
	var held, after []Match
	for _, m := range all {
		if !m.FirstSeen.IsZero() && t.Before(m.FirstSeen) {
			continue
		}
		if m.Cached || !t.After(m.LastSeen) {
			held = append(held, m)
		} else {
			after = append(after, m)
		}
	}
	if len(held) > 0 {
		return held, true
	}
	// No period covers t: the likeliest owner is whoever was seen most
	// recently before it, since later periods have already been excluded.
	var latest time.Time
	for _, m := range after {
		if m.LastSeen.After(latest) {
			latest = m.LastSeen
		}
	}
	after = slices.DeleteFunc(after, func(m Match) bool { return !m.LastSeen.Equal(latest) })
	return after, len(after) == 0
}
