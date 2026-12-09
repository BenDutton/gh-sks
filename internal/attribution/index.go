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
	// Synced is when a cached key was last fetched from GitHub (zero if
	// unknown). Only set for cached matches.
	Synced time.Time
	// Cached is true if the key is in the cache now. Otherwise the match
	// comes from the fingerprint history and the key has since been removed.
	Cached bool
	// Served is true for a cached key that logins accept now. A key kept in
	// the cache past its max_stale, or whose mapping is gone, is not.
	Served bool
	// MaybeSince, if set, is the earliest the period may have begun: the key
	// was served (again) at some time between MaybeSince and FirstSeen that
	// no recording saw, so logins in between are uncertain.
	MaybeSince time.Time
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
	// LastSeen is when a sync last saw the key in the cache and served. Set
	// for history matches and for cached keys that are no longer served.
	LastSeen time.Time
}

// Index maps fingerprints to their owners.
type Index map[string][]Match

// NewIndex builds an index from the cache and, if historyPath is not empty,
// the fingerprint history, judging which cached keys are served by policies
// at now. For a key still served, the history supplies when its current
// period began; its earlier periods become history matches. A key cached
// but no longer served takes its most recent period from the history, so
// logins are attributed to it only up to when it was last seen served.
func NewIndex(cache keycache.Cache, historyPath string, policies Policies, now time.Time) (Index, error) {
	idx := Index{}
	cached, err := readCache(cache, policies, now)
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
	// lastRecorded is the most recent recording of the history: a served
	// key with no period at all began being served after it.
	var lastRecorded time.Time
	for _, e := range entries {
		if e.LastSeen.After(lastRecorded) {
			lastRecorded = e.LastSeen
		}
	}
	latest := latestEntries(entries)
	for _, c := range cached {
		k := ownerKey{c.fp, c.linux, c.github}
		served, until := c.served, c.until
		m := Match{LinuxUser: c.linux, GitHubUser: c.github, Expires: c.expires, Synced: c.synced, Cached: true, Served: served, Withheld: c.withheld, Damaged: c.damaged}
		switch i, hasLatest := latest[k]; {
		case served:
			if i, ok := open[k]; ok {
				m.FirstSeen, m.MaybeSince = entries[i].FirstSeen, entries[i].MaybeSince
				current[i] = true
				break
			}
			if len(entries) == 0 {
				break // no history: the start is unknown, as before
			}
			// Served again (say max_stale was raised) or newly cached
			// since the last recording. It holds the key now, and may
			// have since the end of its last period (or the last
			// recording, if it has none), so logins in between are
			// uncertain. Its earlier periods stay history matches.
			m.FirstSeen, m.MaybeSince = now, lastRecorded
			if hasLatest {
				m.MaybeSince = entries[i].LastSeen
			}
		case hasLatest:
			m.FirstSeen, m.MaybeSince = entries[i].FirstSeen, entries[i].MaybeSince
			m.LastSeen = entries[i].LastSeen
			if entries[i].Open {
				// No sync has run since the key stopped being served.
				// Its period ends when logins stopped accepting it, if
				// known, else at the last recording. A closed period
				// keeps the end it was recorded with: today's policy
				// says nothing about an earlier one.
				m.LastSeen = endOf(m.LastSeen, until, now)
			}
			current[i] = true
		default:
			m.LastSeen = endOf(time.Time{}, until, now)
		}
		idx.add(c.fp, m)
	}
	for i, h := range entries {
		if !current[i] {
			idx.add(h.Fingerprint, Match{LinuxUser: h.LinuxUser, GitHubUser: h.GitHubUser, FirstSeen: h.FirstSeen, MaybeSince: h.MaybeSince, LastSeen: h.LastSeen})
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
	synced   time.Time
	served   bool      // logins accept the key now, as policies judge it
	until    time.Time // if not served, when logins stopped accepting it (zero if unknown)
	withheld bool      // not served by 'gh-sks keys' now
	damaged  bool      // withheld only because the cache file is damaged
}

// readCache parses every cache entry, judging each key by policies at now.
// Entries that are not regular files or are too large are skipped: they
// cannot be trusted and sshd would not accept keys from them either.
//
// One owner can hold a key through several cached lines, one per from=
// restriction. It is reported once: served if any line is served, taking
// the expiration, sync time and withheld state of the line that serves it
// longest (a line that is not withheld over one that is, then the latest
// expiration, where none is the latest), and, if no line is served, ending
// when the last of them stopped being served.
func readCache(cache keycache.Cache, policies Policies, now time.Time) ([]cachedEntry, error) {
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
		judge := func(e keycache.Entry) cachedEntry {
			c := cachedEntry{linux: name, github: e.GitHubUser, expires: e.Expires, synced: e.Synced}
			c.served, c.until = policies.serves(c, now)
			return c
		}
		// What 'gh-sks keys' would serve now. Lines it refuses for their
		// expiration or max_stale are not served either; Match.Served and
		// Match.Expires report those.
		accept := func(e keycache.Entry) bool { return judge(e).served }
		served := map[[2]string]bool{}
		for _, line := range strings.Split(string(keycache.ActiveFunc(data, now, accept)), "\n") {
			if e, ok, err := keycache.ParseLine(line); ok && err == nil {
				served[[2]string{keycache.KeyID(e.Key), e.GitHubUser}] = true
			}
		}
		conflicting := keycache.Conflicting(data, now, accept)
		merged := map[ownerKey]int{} // -> position in out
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
			c := judge(e)
			c.fp = fp
			// A key logins refuse for its expiration or max_stale is
			// reported as such, not as withheld.
			c.withheld = c.served && !served[[2]string{keycache.KeyID(e.Key), e.GitHubUser}]
			c.damaged = c.withheld && e.Withheld && !conflicting[keycache.KeyID(e.Key)]
			k := ownerKey{fp, name, e.GitHubUser}
			pos, dup := merged[k]
			if !dup {
				merged[k] = len(out)
				out = append(out, c)
				continue
			}
			m := &out[pos]
			until := m.until
			if c.until.After(until) {
				until = c.until
			}
			switch {
			case m.served != c.served:
				if c.served {
					*m = c
				}
			case m.withheld != c.withheld:
				if m.withheld {
					*m = c
				}
			case m.expires.IsZero():
			case c.expires.IsZero() || c.expires.After(m.expires):
				*m = c
			}
			if !m.served {
				m.until = until
			}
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
	unsure := false
	for _, m := range all {
		// A period counts from FirstSeen, or from MaybeSince if it may have
		// begun earlier, in which case logins before FirstSeen are uncertain.
		start := m.FirstSeen
		if !m.MaybeSince.IsZero() {
			start = m.MaybeSince
		}
		if !start.IsZero() && t.Before(start) {
			continue
		}
		if (m.Cached && m.Served) || !t.After(m.LastSeen) {
			held = append(held, m)
			unsure = unsure || (!m.MaybeSince.IsZero() && t.Before(m.FirstSeen))
		} else {
			after = append(after, m)
		}
	}
	if len(held) > 0 {
		return held, !unsure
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
