// Package config reads and edits the gh-sks mapping file.
//
// The file contains one "<linux_user> <github_username> [key=value ...]"
// mapping per line, such as "deploy octocat id=583231
// expires=2025-06-30T17:00:00Z". Blank lines and lines starting with # are
// ignored. The optional key=value fields may appear in any order; Fields
// lists the keys that are recognised.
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

// IDPrefix introduces the optional GitHub user ID field of a mapping line.
const IDPrefix = "id="

// FromPrefix introduces the optional source address restriction of a
// mapping line.
const FromPrefix = "from="

// Mapping grants a GitHub user's public keys access to a Linux account.
type Mapping struct {
	LinuxUser  string
	GitHubUser string
	// ID, when non-zero, pins the mapping to the GitHub account with this
	// numeric ID. Account IDs never change or get reused, unlike usernames.
	ID int64
	// Expires, when non-zero, is the instant the grant stops authorizing
	// logins. It is always stored in UTC with second precision.
	Expires time.Time
	// From, when non-empty, limits the grant to clients connecting from these
	// addresses. It is a canonical address list as returned by ParseFrom.
	From string
}

// String formats m as a mapping file line.
func (m Mapping) String() string {
	s := m.LinuxUser + " " + m.GitHubUser
	if m.ID != 0 {
		s += " " + IDPrefix + strconv.FormatInt(m.ID, 10)
	}
	if !m.Expires.IsZero() {
		s += " " + ExpiresPrefix + FormatExpiry(m.Expires)
	}
	if m.From != "" {
		s += " " + FromPrefix + m.From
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

// ParseID parses a GitHub user ID: a positive decimal integer without a
// sign or leading zeros.
func ParseID(s string) (int64, error) {
	id, err := strconv.ParseInt(s, 10, 64)
	if err != nil || id <= 0 || strconv.FormatInt(id, 10) != s {
		return 0, fmt.Errorf("invalid github user id %q", s)
	}
	return id, nil
}

// AddCommand returns the "gh-sks add" command that grants githubUser access
// to linuxUser with the given expiration and source address restriction, so
// suggested fixes never turn a temporary or restricted grant into a
// permanent or unrestricted one. repin adds --repin, which lets the
// command move an existing pin to a different account.
func AddCommand(linuxUser, githubUser string, expires time.Time, from string, repin bool) string {
	s := "sudo gh-sks add "
	if repin {
		s += "--repin "
	}
	s += ShellQuote(linuxUser) + " " + githubUser
	if !expires.IsZero() {
		s += " --expires " + FormatExpiry(expires)
	}
	if from != "" {
		s += " --from " + ShellQuote(from)
	}
	return s
}

// PairGrant returns the expiration and source address restriction that an
// 'add' command must carry to keep the grants for m's pair among ms as they
// are. 'add' writes one expiration and restriction to every line of a pair,
// so ok is false when the lines have different restrictions: no single
// command keeps them, and a suggested fix must not quietly widen one.
func PairGrant(ms []Mapping, m Mapping) (expires time.Time, from string, ok bool) {
	first := true
	for _, o := range ms {
		if !o.Equal(m) {
			continue
		}
		if !first && o.From != from {
			return time.Time{}, "", false
		}
		first = false
		from = o.From
	}
	return EffectiveExpiry(ms, m), from, true
}

// KeepGrantCommand returns the 'gh-sks add' command that grants githubUser
// to m's Linux user with the expiration and source address restriction of
// m's pair among ms. ok is false, and the command empty, when the pair's
// lines have different restrictions; see PairGrant.
func KeepGrantCommand(ms []Mapping, m Mapping, githubUser string, repin bool) (cmd string, ok bool) {
	exp, from, ok := PairGrant(ms, m)
	if !ok {
		return "", false
	}
	return AddCommand(m.LinuxUser, githubUser, exp, from, repin), true
}

// MixedFromFix is the fix to suggest instead of a command when
// KeepGrantCommand finds no single one.
func MixedFromFix(m Mapping) string {
	return fmt.Sprintf("edit the mapping file by hand: the lines for %s %s have different from= values, which one 'gh-sks add' command cannot keep", m.LinuxUser, m.GitHubUser)
}

// ShellQuote quotes s as one POSIX shell word, so a suggested command can be
// pasted as is. Linux usernames may contain characters such as \ or $.
func ShellQuote(s string) string {
	if s != "" && strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_.@+=%,", r))
	}) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// EffectiveExpiry returns when the grants for m's pair among ms end: the
// zero time if any line for the pair never expires, otherwise the latest
// expiration, as sync applies it.
func EffectiveExpiry(ms []Mapping, m Mapping) time.Time {
	var latest time.Time
	for _, o := range ms {
		if !o.Equal(m) {
			continue
		}
		if o.Expires.IsZero() {
			return time.Time{}
		}
		if o.Expires.After(latest) {
			latest = o.Expires
		}
	}
	return latest
}

// Pinned reports whether m is pinned to a GitHub user ID.
func (m Mapping) Pinned() bool { return m.ID != 0 }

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
	{Key: "id", Set: func(m *Mapping, v string) (err error) {
		m.ID, err = ParseID(v)
		return err
	}},
	{Key: "expires", Set: func(m *Mapping, v string) (err error) {
		m.Expires, err = ParseExpiry(v)
		return err
	}},
	{Key: "from", Set: func(m *Mapping, v string) (err error) {
		m.From, err = ParseFrom(v)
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
	fh, err := os.Open(path)
	if err != nil {
		return File{}, err
	}
	defer fh.Close()
	return Parse(fh)
}

// AddResult describes what Add did.
type AddResult int

const (
	// Unchanged means an equivalent mapping with the same ID, expiration
	// and source address restriction exists.
	Unchanged AddResult = iota
	// Added means a new mapping line was appended.
	Added
	// Updated means existing lines for the pair now carry m's ID,
	// expiration and source address restriction.
	Updated
)

// PinChangedError means a pair is already pinned to a different GitHub
// account than the one being added, and moving the pin was not allowed.
type PinChangedError struct {
	Mapping  Mapping // as requested, with the new account's ID
	PinnedID int64   // the account the existing mapping is pinned to
}

func (e *PinChangedError) Error() string {
	return fmt.Sprintf("GitHub user %s now belongs to account %d, but the mapping for %s is pinned to account %d",
		e.Mapping.GitHubUser, e.Mapping.ID, e.Mapping.LinuxUser, e.PinnedID)
}

// Add appends m to the file at path, creating it if needed. If the pair is
// already mapped, its lines are rewritten with m's ID, expiration and
// source address restriction instead, so re-adding a pair pins it and
// changes or clears them. If the pair is already pinned to a different
// account, Add changes nothing and returns a *PinChangedError; use Repin
// to move it.
func Add(path string, m Mapping) (AddResult, error) {
	return add(path, m, false)
}

// Repin is Add that may also move an existing pin to m's account.
func Repin(path string, m Mapping) (AddResult, error) {
	return add(path, m, true)
}

func add(path string, m Mapping, repin bool) (AddResult, error) {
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
			if !repin && existing.Pinned() && m.Pinned() && existing.ID != m.ID {
				return Unchanged, &PinChangedError{Mapping: m, PinnedID: existing.ID}
			}
			if existing.ID != m.ID || !existing.Expires.Equal(m.Expires) || existing.From != m.From {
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

// Pin records GitHub user IDs on unpinned mapping lines in the file at path,
// preserving comments and other lines. id returns the ID to record for a
// mapping, or 0 to leave its line alone. Lines that are already pinned are
// never changed, and an unpinned duplicate of a pinned pair is only pinned
// to the same account: re-pinning is an explicit "gh-sks add --repin". Pin
// returns the lines it pinned and, for duplicates left unpinned because
// their pair is pinned to a different account, one PinChangedError each.
func Pin(path string, id func(Mapping) int64) (pinned []Mapping, conflicts []*PinChangedError, err error) {
	if _, err := os.Stat(path); err != nil {
		return nil, nil, err
	}
	unlock, err := lockConfig(path)
	if err != nil {
		return nil, nil, err
	}
	defer unlock()

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	// A pair already pinned on another line keeps that pin: pinning a
	// duplicate line to a different account would need "add --repin".
	type pair struct{ linux, gh string }
	pins := map[pair][]int64{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		if m, skip, err := parseLine(sc.Text()); !skip && err == nil && m.Pinned() {
			p := pair{m.LinuxUser, m.GitHubUser}
			pins[p] = append(pins[p], m.ID)
		}
	}
	var out bytes.Buffer
	sc = bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := sc.Text()
		if existing, skip, err := parseLine(line); !skip && err == nil && !existing.Pinned() {
			have := pins[pair{existing.LinuxUser, existing.GitHubUser}]
			switch n := id(existing); {
			case n <= 0:
			case slices.ContainsFunc(have, func(h int64) bool { return h != n }):
				// Every existing pin must name this account: one that
				// differs would otherwise be outlived by this line.
				existing.ID = n
				other := have[slices.IndexFunc(have, func(h int64) bool { return h != n })]
				conflicts = append(conflicts, &PinChangedError{Mapping: existing, PinnedID: other})
			default:
				existing.ID = n
				line = existing.String()
				pinned = append(pinned, existing)
			}
		}
		out.WriteString(line)
		out.WriteByte('\n')
	}
	if err := sc.Err(); err != nil {
		return nil, nil, err
	}
	if len(pinned) == 0 {
		return nil, conflicts, nil
	}
	return pinned, conflicts, writePreservingMeta(path, out.Bytes())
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
