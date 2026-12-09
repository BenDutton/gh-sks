// Package config reads and edits the gh-sks mapping file.
//
// The file contains one "<linux_user> <github_username> [key=value ...]"
// mapping per line. Blank lines and lines starting with # are ignored. The
// optional key=value fields may appear in any order; Fields lists the keys
// that are recognised.
package config

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/BenDutton/gh-sks/internal/atomicfile"
)

// ExpiresPrefix introduces the optional expiration field of a mapping line.
const ExpiresPrefix = "expires="

// FromPrefix introduces the optional source address restriction of a
// mapping line.
const FromPrefix = "from="

// Mapping grants a GitHub user's public keys access to a Linux account.
type Mapping struct {
	LinuxUser  string
	GitHubUser string
	// Expires, when non-zero, is the instant the grant stops authorizing
	// logins. It is always stored in UTC with second precision.
	Expires time.Time
	// From, when non-empty, limits the grant to clients connecting from these
	// addresses. It is a canonical address list as returned by ParseFrom.
	From string
	// MaxStale, when set, overrides the global max_stale for this grant.
	MaxStale MaxStale
}

// String formats m as a mapping file line.
func (m Mapping) String() string {
	s := m.LinuxUser + " " + m.GitHubUser
	if !m.Expires.IsZero() {
		s += " " + ExpiresPrefix + FormatExpiry(m.Expires)
	}
	if m.From != "" {
		s += " " + FromPrefix + m.From
	}
	if m.MaxStale.Set() {
		s += " " + MaxStalePrefix + m.MaxStale.String()
	}
	return s
}

// Expired reports whether the grant no longer authorizes logins at now. A
// grant is expired from its expiration instant onwards.
func (m Mapping) Expired(now time.Time) bool {
	return !m.Expires.IsZero() && !now.Before(m.Expires)
}

// ParseExpiry parses an RFC 3339 timestamp such as 2025-06-30T17:00:00Z or
// 2025-06-30T17:00:00+02:00. A UTC offset is required so the instant does
// not depend on the server's time zone. Fractional seconds are rejected.
func ParseExpiry(s string) (time.Time, error) {
	invalid := fmt.Errorf("invalid expiration %q: want an RFC 3339 timestamp such as 2025-06-30T17:00:00Z", s)
	// time.Parse is lenient: it accepts fractional seconds even when the
	// layout has none and normalizes out-of-range offsets such as +02:60.
	// Check the exact syntax and offset range first so a typo is rejected
	// rather than turned into a different cutoff.
	sub := expiryRE.FindStringSubmatch(s)
	if sub == nil {
		return time.Time{}, invalid
	}
	if sub[1] != "" {
		if h, _ := strconv.Atoi(sub[1]); h > 23 {
			return time.Time{}, invalid
		}
		if m, _ := strconv.Atoi(sub[2]); m > 59 {
			return time.Time{}, invalid
		}
	}
	t, err := time.Parse(time.RFC3339, s)
	// The zero time means "never expires" throughout gh-sks, so an explicit
	// 0001-01-01T00:00:00Z must not be accepted as a real expiration.
	if err != nil || t.Nanosecond() != 0 || t.IsZero() {
		return time.Time{}, invalid
	}
	return t.UTC(), nil
}

// expiryRE matches YYYY-MM-DDTHH:MM:SS followed by Z or ±HH:MM, capturing
// the offset hours and minutes.
var expiryRE = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:Z|[+-](\d{2}):(\d{2}))$`)

// FormatExpiry formats t as stored in the mapping file and key cache.
func FormatExpiry(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// MaxFromEntries caps a source address list so a mapping line stays far
// below the line length the mapping file reader accepts (64 KiB).
const MaxFromEntries = 256

// ParseFrom parses a comma-separated list of IPv4/IPv6 addresses and CIDR
// ranges, such as 10.8.0.0/16,203.0.113.7, and returns it in canonical form:
// each entry normalized, single-address ranges (/32, /128) written as plain
// addresses, duplicates removed and entries sorted, so equal restrictions
// compare equal as strings.
//
// Validation is strict so the result is always accepted by OpenSSH's from=
// key option and never depends on DNS: hostnames, wildcards, negation,
// zones, IPv4-mapped IPv6 addresses and ranges with host bits set are
// rejected.
func ParseFrom(s string) (string, error) {
	if s == "" {
		return "", errors.New("empty source address list: want IPv4/IPv6 addresses or CIDR ranges such as 10.8.0.0/16,203.0.113.7")
	}
	entries := strings.Split(s, ",")
	if len(entries) > MaxFromEntries {
		return "", fmt.Errorf("too many source addresses (%d): at most %d are allowed; use wider CIDR ranges", len(entries), MaxFromEntries)
	}
	var prefixes []netip.Prefix
	for _, entry := range entries {
		p, err := parseFromEntry(entry)
		if err != nil {
			return "", err
		}
		if !slices.Contains(prefixes, p) {
			prefixes = append(prefixes, p)
		}
	}
	slices.SortFunc(prefixes, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	out := make([]string, len(prefixes))
	for i, p := range prefixes {
		if p.IsSingleIP() {
			out[i] = p.Addr().String()
		} else {
			out[i] = p.String()
		}
	}
	return strings.Join(out, ","), nil
}

func parseFromEntry(entry string) (netip.Prefix, error) {
	invalid := func(why string) error {
		return fmt.Errorf("invalid source address %q: %s", entry, why)
	}
	switch {
	case entry == "":
		return netip.Prefix{}, invalid("empty entry in comma-separated list")
	case strings.HasPrefix(entry, "!"):
		return netip.Prefix{}, invalid("negation is not supported")
	case strings.ContainsAny(entry, "*?"):
		return netip.Prefix{}, invalid("wildcards are not supported; use a CIDR range")
	case strings.Contains(entry, "%"):
		return netip.Prefix{}, invalid("IPv6 zones are not supported")
	}
	var p netip.Prefix
	if strings.Contains(entry, "/") {
		var err error
		if p, err = netip.ParsePrefix(entry); err != nil {
			return netip.Prefix{}, invalid("want an IPv4/IPv6 CIDR range such as 10.8.0.0/16 or 2001:db8::/32")
		}
		if m := p.Masked(); m != p {
			return netip.Prefix{}, invalid(fmt.Sprintf("host bits are set; did you mean %s?", m))
		}
	} else {
		a, err := netip.ParseAddr(entry)
		if err != nil {
			return netip.Prefix{}, invalid("want an IPv4/IPv6 address or CIDR range; hostnames are not supported")
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if p.Addr().Is4In6() {
		// A masked prefix with an IPv4-mapped address has at least 96 bits.
		v4 := netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		hint := v4.String()
		if v4.IsSingleIP() {
			hint = v4.Addr().String()
		}
		return netip.Prefix{}, invalid(fmt.Sprintf("IPv4-mapped IPv6 addresses never match; use the IPv4 form %s", hint))
	}
	return p, nil
}

// Equal reports whether two mappings refer to the same pair. Linux usernames
// are case-sensitive; GitHub usernames are not.
func (m Mapping) Equal(o Mapping) bool {
	return m.LinuxUser == o.LinuxUser && strings.EqualFold(m.GitHubUser, o.GitHubUser)
}

// File is the parsed content of a mapping file.
type File struct {
	Mappings []Mapping
	// Lines[i] is the 1-based line number of Mappings[i].
	Lines []int
	// Malformed lists the lines that are neither a mapping, a comment nor
	// blank. They grant nothing.
	Malformed []LineError
}

// LineError describes a malformed line of a mapping file.
type LineError struct {
	Line int    // 1-based line number
	Text string // the line as written
	Err  error
}

func (e LineError) Error() string { return fmt.Sprintf("line %d: %v", e.Line, e.Err) }

func (e LineError) Unwrap() error { return e.Err }

// Field describes an optional key=value field of a mapping line.
type Field struct {
	Key string
	// Set validates value and stores it in m.
	Set func(m *Mapping, value string) error
}

// Fields is the registry of optional key=value fields. A line with any other
// key is malformed.
var Fields = []Field{
	{Key: "expires", Set: func(m *Mapping, v string) (err error) {
		m.Expires, err = ParseExpiry(v)
		return err
	}},
	{Key: "from", Set: func(m *Mapping, v string) (err error) {
		m.From, err = ParseFrom(v)
		return err
	}},
	{Key: "max_stale", Set: func(m *Mapping, v string) (err error) {
		m.MaxStale, err = ParseMaxStale(v)
		return err
	}},
}

func lookupField(key string) (Field, bool) {
	for _, f := range Fields {
		if f.Key == key {
			return f, true
		}
	}
	return Field{}, false
}

var githubUserRE = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$`)

// NewMapping validates and normalises a mapping. GitHub usernames are
// lowercased because GitHub treats them case-insensitively.
func NewMapping(linuxUser, githubUser string) (Mapping, error) {
	linuxUser = strings.TrimSpace(linuxUser)
	githubUser = strings.TrimSpace(githubUser)
	if linuxUser == "" || strings.HasPrefix(linuxUser, ".") ||
		strings.ContainsAny(linuxUser, "/:\x00") ||
		strings.IndexFunc(linuxUser, unicode.IsSpace) >= 0 {
		return Mapping{}, fmt.Errorf("invalid linux username %q", linuxUser)
	}
	if !githubUserRE.MatchString(githubUser) {
		return Mapping{}, fmt.Errorf("invalid github username %q", githubUser)
	}
	return Mapping{LinuxUser: linuxUser, GitHubUser: strings.ToLower(githubUser)}, nil
}

func parseLine(line string) (m Mapping, skip bool, err error) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return Mapping{}, true, nil
	}
	fields := strings.Fields(trimmed)
	if len(fields) < 2 {
		return Mapping{}, false, fmt.Errorf("expected <linux_user> <github_user> [key=value ...], got 1 field")
	}
	m, err = NewMapping(fields[0], fields[1])
	if err != nil {
		return Mapping{}, false, err
	}
	seen := map[string]bool{}
	for _, kv := range fields[2:] {
		key, val, ok := strings.Cut(kv, "=")
		if !ok {
			return Mapping{}, false, fmt.Errorf("unexpected field %q: want key=value", kv)
		}
		f, known := lookupField(key)
		if !known {
			return Mapping{}, false, fmt.Errorf("unknown field %q", key)
		}
		if seen[key] {
			return Mapping{}, false, fmt.Errorf("duplicate field %q", key)
		}
		seen[key] = true
		if err := f.Set(&m, val); err != nil {
			return Mapping{}, false, err
		}
	}
	return m, false, nil
}

// Parse reads mappings from r. Malformed lines are recorded in
// File.Malformed rather than returned as an error, so one bad line never
// stops the other mappings from working; the error is only for reading r.
func Parse(r io.Reader) (File, error) {
	var f File
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		m, skip, err := parseLine(line)
		switch {
		case skip:
		case err != nil:
			f.Malformed = append(f.Malformed, LineError{Line: n, Text: line, Err: err})
		default:
			f.Mappings = append(f.Mappings, m)
			f.Lines = append(f.Lines, n)
		}
	}
	return f, sc.Err()
}

// Load reads and parses the mapping file at path.
func Load(path string) (File, error) {
	fh, err := openRegular(path)
	if err != nil {
		return File{}, err
	}
	defer fh.Close()
	return Parse(fh)
}

// AddResult describes what Add did.
type AddResult int

const (
	// Unchanged means an equivalent mapping with the same options exists.
	Unchanged AddResult = iota
	// Added means a new mapping line was appended.
	Added
	// Updated means existing lines for the pair now carry m's options.
	Updated
)

// Add appends m to the file at path, creating it if needed. If the pair is
// already mapped, its lines are rewritten with m's expiration, source
// address restriction and max_stale instead, so re-adding a pair changes or
// clears them.
func Add(path string, m Mapping) (AddResult, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return Unchanged, err
	}
	unlock, err := lockConfig(path)
	if err != nil {
		return Unchanged, err
	}
	defer unlock()

	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return Unchanged, err
	}
	var out bytes.Buffer
	found, changed := false, false
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := sc.Text()
		if existing, skip, err := parseLine(line); !skip && err == nil && existing.Equal(m) {
			found = true
			if !existing.Expires.Equal(m.Expires) || existing.From != m.From || existing.MaxStale != m.MaxStale {
				changed = true
				line = m.String()
			}
		}
		out.WriteString(line)
		out.WriteByte('\n')
	}
	if err := sc.Err(); err != nil {
		return Unchanged, err
	}
	switch {
	case found && !changed:
		return Unchanged, nil
	case found:
		return Updated, writePreservingMeta(path, out.Bytes())
	}
	if len(data) > 0 && data[len(data)-1] != '\n' {
		data = append(data, '\n')
	}
	data = append(data, m.String()+"\n"...)
	return Added, writePreservingMeta(path, data)
}

// Remove deletes every line matching m's pair from the file at path,
// whatever its expiration and source address restriction, preserving comments and other lines. It returns
// false if no matching line was found.
func Remove(path string, m Mapping) (bool, error) {
	if _, err := os.Stat(path); err != nil {
		return false, err
	}
	unlock, err := lockConfig(path)
	if err != nil {
		return false, err
	}
	defer unlock()

	data, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	var out bytes.Buffer
	removed := false
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := sc.Text()
		if existing, skip, err := parseLine(line); !skip && err == nil && existing.Equal(m) {
			removed = true
			continue
		}
		out.WriteString(line)
		out.WriteByte('\n')
	}
	if err := sc.Err(); err != nil {
		return false, err
	}
	if !removed {
		return false, nil
	}
	return true, writePreservingMeta(path, out.Bytes())
}

func writePreservingMeta(path string, data []byte) error {
	perm := os.FileMode(0o644)
	uid, gid := -1, -1
	var chown atomicfile.ChownFunc
	if fi, err := os.Stat(path); err == nil {
		perm = fi.Mode().Perm()
		uid, gid = fileOwner(fi)
		if uid >= 0 && gid >= 0 {
			chown = (*os.File).Chown
		}
	}
	return atomicfile.Write(path, data, perm, uid, gid, chown)
}
