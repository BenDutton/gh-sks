package config

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// MaxStalePrefix introduces the optional max_stale field of a mapping line.
const MaxStalePrefix = "max_stale="

// MaxStale is how long cached keys may go without a successful sync before
// gh-sks stops serving them. The zero value means "not set here": inherit
// the next level (mapping, then global setting, then DefaultMaxStale).
type MaxStale time.Duration

const (
	// MaxStaleOff disables the check.
	MaxStaleOff MaxStale = -1
	// DefaultMaxStale applies when neither the mapping nor the global
	// settings file sets max_stale. It is long enough that short outages do
	// not lock anyone out.
	DefaultMaxStale = MaxStale(7 * 24 * time.Hour)
	// minMaxStale is the shortest limit accepted. Sync times are recorded
	// to the second and the timer runs every 15 minutes, so shorter limits
	// would only cut keys off between syncs.
	minMaxStale = MaxStale(time.Minute)
	// maxMaxStale keeps day arithmetic far from time.Duration overflow.
	maxMaxStale = MaxStale(36500 * 24 * time.Hour)
)

// maxStaleRE matches an optional whole number of days followed by an
// optional unsigned Go duration, e.g. 7d, 36h, 1d12h, 90m.
var maxStaleRE = regexp.MustCompile(`^(?:(\d+)d)?((?:\d+(?:\.\d+)?(?:h|m|s))*)$`)

// ParseMaxStale parses "off" or a duration such as 7d, 72h, 1d12h or 90m.
// Values must be whole seconds and at least one minute.
func ParseMaxStale(s string) (MaxStale, error) {
	if s == "off" {
		return MaxStaleOff, nil
	}
	invalid := fmt.Errorf("invalid max_stale %q: want a duration of at least 1m such as 7d, 72h or 90m, or off", s)
	sub := maxStaleRE.FindStringSubmatch(s)
	if sub == nil || (sub[1] == "" && sub[2] == "") {
		return 0, invalid
	}
	var d time.Duration
	if sub[1] != "" {
		days, err := strconv.ParseInt(sub[1], 10, 64)
		if err != nil || days > int64(maxMaxStale/MaxStale(24*time.Hour)) {
			return 0, invalid
		}
		d = time.Duration(days) * 24 * time.Hour
	}
	if sub[2] != "" {
		rest, err := time.ParseDuration(sub[2])
		if err != nil || rest > time.Duration(maxMaxStale) {
			return 0, invalid
		}
		d += rest
	}
	if d < time.Duration(minMaxStale) || d > time.Duration(maxMaxStale) || d%time.Second != 0 {
		return 0, invalid
	}
	return MaxStale(d), nil
}

// String formats d as written in config files: "off", or days followed by
// any remaining hours, minutes and seconds, e.g. "7d", "36h" or "1d12h".
// The zero value formats as "".
func (d MaxStale) String() string {
	switch {
	case d == MaxStaleOff:
		return "off"
	case d <= 0:
		return ""
	}
	const day = 24 * time.Hour
	dur := time.Duration(d)
	if days := dur / day; days > 0 && dur%day == 0 {
		return strconv.FormatInt(int64(days), 10) + "d"
	}
	// time.Duration prints zero components below the largest unit, e.g.
	// 1h0m0s. Drop them, but never a nonzero value such as the 30s in
	// 1h2m30s.
	s := dur.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

// Set reports whether d holds a value rather than inheriting one.
func (d MaxStale) Set() bool { return d != 0 }

// Enabled reports whether d enforces a limit.
func (d MaxStale) Enabled() bool { return d > 0 }

// Duration returns the limit. It is only meaningful when Enabled.
func (d MaxStale) Duration() time.Duration { return time.Duration(d) }

// Or returns d if it is set and fallback otherwise.
func (d MaxStale) Or(fallback MaxStale) MaxStale {
	if d.Set() {
		return d
	}
	return fallback
}

// looser reports whether d allows keys to stay fresh longer than o. Both
// must be set.
func (d MaxStale) looser(o MaxStale) bool {
	if o == MaxStaleOff {
		return false
	}
	return d == MaxStaleOff || d > o
}

// Stale reports whether keys last synced at synced are past d at now. Keys
// with no sync time (cached before gh-sks tracked it) are never stale.
func (d MaxStale) Stale(synced, now time.Time) bool {
	return d.Enabled() && !synced.IsZero() && !now.Before(synced.Add(d.Duration()))
}

// Pairs indexes a file's mappings by pair, so that resolving many pairs
// does not rescan the whole file for each one. Build it once per operation
// with File.Pairs.
type Pairs map[pairKey][]Mapping

type pairKey struct{ linux, github string }

func keyOf(linuxUser, githubUser string) pairKey {
	// Linux usernames are case-sensitive; GitHub usernames are not.
	return pairKey{linuxUser, strings.ToLower(githubUser)}
}

// Pairs indexes f's mappings by pair.
func (f File) Pairs() Pairs {
	p := make(Pairs, len(f.Mappings))
	for _, m := range f.Mappings {
		k := keyOf(m.LinuxUser, m.GitHubUser)
		p[k] = append(p[k], m)
	}
	return p
}

// Grants reports whether the pair has an unexpired line at now.
func (p Pairs) Grants(linuxUser, githubUser string, now time.Time) bool {
	for _, m := range p[keyOf(linuxUser, githubUser)] {
		if !m.Expired(now) {
			return true
		}
	}
	return false
}

// ServedUntil reports whether logins accept the pair's keys last synced at
// synced at now, by the same rules as Policy, and if not, when they stopped:
// each line serves until the earlier of its expiration and its max_stale
// cutoff, and the pair is served until the latest of those. until is zero
// when the pair has no line, as when its keys stopped being served is then
// not known.
func (p Pairs) ServedUntil(linuxUser, githubUser string, synced time.Time, s Settings, now time.Time) (served bool, until time.Time) {
	lines := p[keyOf(linuxUser, githubUser)]
	global := s.MaxStale.Or(DefaultMaxStale)
	for _, m := range lines {
		end := m.Expires
		if limit := m.MaxStale.Or(global); limit.Enabled() && !synced.IsZero() {
			if cut := synced.Add(limit.Duration()); end.IsZero() || cut.Before(end) {
				end = cut
			}
		}
		if end.IsZero() || now.Before(end) {
			return true, time.Time{}
		}
		if end.After(until) {
			until = end
		}
	}
	return false, until
}

// Policy returns the login policy for linuxUser's cached keys at now: the
// limit for each GitHub user and whether a current mapping grants it. Its
// type is keycache.Policy, which this package cannot name.
func (p Pairs) Policy(linuxUser string, s Settings, now time.Time) func(githubUser string) (MaxStale, bool) {
	return func(githubUser string) (MaxStale, bool) {
		return p.MaxStaleFor(linuxUser, githubUser, s, now), p.Grants(linuxUser, githubUser, now)
	}
}

// MaxStaleFor resolves the max_stale that applies to the pair at now: the
// mapping's own value, else the global setting, else DefaultMaxStale. When
// the pair is listed more than once the most permissive value among its
// unexpired lines wins, matching how duplicate expirations are resolved; an
// expired line grants nothing, so it cannot loosen the limit. A pair with no
// unexpired line gets the global value.
func (p Pairs) MaxStaleFor(linuxUser, githubUser string, s Settings, now time.Time) MaxStale {
	global := s.MaxStale.Or(DefaultMaxStale)
	var best MaxStale
	for _, m := range p[keyOf(linuxUser, githubUser)] {
		if m.Expired(now) {
			continue
		}
		if v := m.MaxStale.Or(global); !best.Set() || v.looser(best) {
			best = v
		}
	}
	return best.Or(global)
}

// Settings holds the global options from gh-sks.conf.
type Settings struct {
	// MaxStale is the global default; zero means DefaultMaxStale.
	MaxStale MaxStale
}

// ParseSettings reads "key = value" lines. Blank lines and lines starting
// with # are ignored. Unknown keys and invalid values are reported in
// warnings and otherwise ignored, so a typo falls back to the built-in
// default instead of failing logins.
func ParseSettings(r io.Reader) (s Settings, warnings []string, err error) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		key, val = strings.TrimSpace(key), strings.TrimSpace(val)
		switch {
		case !ok:
			warnings = append(warnings, fmt.Sprintf("ignoring malformed setting %q: want key = value", line))
		case key == "max_stale":
			v, err := ParseMaxStale(val)
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("ignoring setting: %v; using the built-in default %s", err, DefaultMaxStale))
				s.MaxStale = 0
				continue
			}
			s.MaxStale = v
		default:
			warnings = append(warnings, fmt.Sprintf("ignoring unknown setting %q", key))
		}
	}
	return s, warnings, sc.Err()
}

// LoadSettings reads the global settings file. A missing file, or an empty
// path, yields the defaults.
func LoadSettings(path string) (Settings, []string, error) {
	if path == "" {
		return Settings{}, nil, nil
	}
	fh, err := openRegular(path)
	if errors.Is(err, fs.ErrNotExist) {
		return Settings{}, nil, nil
	}
	if err != nil {
		return Settings{}, nil, err
	}
	defer fh.Close()
	return ParseSettings(fh)
}
