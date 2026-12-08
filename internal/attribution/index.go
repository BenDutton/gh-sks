package attribution

import (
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
	// LastSeen is when a sync last saw the key in the cache. Only set for
	// history matches.
	LastSeen time.Time
}

// Index maps fingerprints to their owners.
type Index map[string][]Match

// NewIndex builds an index from the cache and, if historyPath is not empty,
// the fingerprint history. A key in the cache always wins over a history
// entry for the same Linux and GitHub user.
func NewIndex(cache keycache.Cache, historyPath string) (Index, error) {
	idx := Index{}
	users, err := cache.Users()
	if err != nil {
		return nil, err
	}
	for _, name := range users {
		data, err := cache.Read(name)
		if err != nil {
			return nil, err
		}
		for _, e := range cachedEntries(name, data) {
			idx.add(e.fp, Match{LinuxUser: name, GitHubUser: e.github, Expires: e.expires, Cached: true})
		}
	}
	if historyPath == "" {
		return idx, nil
	}
	hist, err := ReadHistory(historyPath)
	if err != nil {
		return nil, err
	}
	for _, h := range hist {
		dup := slices.ContainsFunc(idx[h.Fingerprint], func(m Match) bool {
			return m.LinuxUser == h.LinuxUser && m.GitHubUser == h.GitHubUser
		})
		if !dup {
			idx.add(h.Fingerprint, Match{LinuxUser: h.LinuxUser, GitHubUser: h.GitHubUser, LastSeen: h.LastSeen})
		}
	}
	return idx, nil
}

func (idx Index) add(fp string, m Match) {
	idx[fp] = append(idx[fp], m)
}

// Lookup returns the owners of fp, which may be given with or without the
// "SHA256:" prefix. Cached matches come before history matches.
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
		default:
			return strings.Compare(a.GitHubUser, b.GitHubUser)
		}
	})
	return out
}

type cachedEntry struct {
	fp      string
	github  string
	expires time.Time
}

// cachedEntries parses the keys in one cache file. Lines without an owner
// tag or a parseable key are skipped.
func cachedEntries(name string, data []byte) []cachedEntry {
	var out []cachedEntry
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		key, gh, expires, ok, err := keycache.ParseLine(line)
		if !ok || err != nil {
			continue
		}
		fp, err := Fingerprint(key)
		if err != nil {
			continue
		}
		out = append(out, cachedEntry{fp: fp, github: gh, expires: expires})
	}
	return out
}
