// Package keycache stores each Linux user's synced keys as a file that sshd
// reads at login through AuthorizedKeysCommand.
package keycache

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/BenDutton/gh-sks/internal/atomicfile"
	"github.com/BenDutton/gh-sks/internal/config"
)

// ErrNotRegular means a cache entry is a symlink or other non-regular file.
// Such entries are never read through; Write replaces them.
var ErrNotRegular = errors.New("not a regular file")

// MaxEntrySize bounds a cache entry. GitHub accounts carry a handful of
// keys, so 4 MiB (tens of thousands of keys) is only reached by a damaged
// or planted file.
const MaxEntrySize = 4 << 20

// ErrTooLarge means a cache entry exceeds MaxEntrySize.
var ErrTooLarge = errors.New("larger than 4 MiB")

// ownerPrefix tags each cached key with the GitHub user it came from.
const ownerPrefix = "github:"

// SyncedPrefix introduces the time a cached key was last fetched from GitHub.
const SyncedPrefix = "synced="

// fromOption is the OpenSSH key option that limits a key to source addresses.
const fromOption = "from="

// withheldPrefix starts the line of a key that sync withholds because one
// Linux user is granted it under conflicting source address restrictions.
// The line is an authorized_keys comment, so sshd never accepts the key,
// and 'gh-sks keys' drops it; sync reads it back to keep detecting the
// conflict while GitHub is unreachable.
const withheldPrefix = "#gh-sks-withheld "

// Entry is one cached key and the grant that authorizes it.
type Entry struct {
	Key        string // the bare public key, e.g. "ssh-ed25519 AAAA..."
	GitHubUser string // the GitHub user the key came from
	// Synced is when the key was last fetched from GitHub. It is zero for
	// lines cached before gh-sks recorded it.
	Synced   time.Time
	Expires  time.Time // zero when the grant does not expire
	From     string    // canonical source address list; empty for any address
	Withheld bool      // stored as a comment line that never authorizes a login
}

// String formats e as a cached key line:
//
//	[from="<addresses>"] <key> [synced=<RFC 3339>] github:<user> [expires=<RFC 3339>]
//
// prefixed with "#gh-sks-withheld " when e is withheld.
//
// The source restriction is written as a leading OpenSSH key option, so
// sshd enforces it on the line exactly as cached, including by older
// gh-sks versions that serve the cache without understanding it. The
// trailing fields form the key's comment, so sshd ignores them. synced=
// sits before the owner tag so that versions which only know the
// "<key> github:<user> [expires=...]" layout still find the owner and
// expiration in the last two fields and treat synced= as part of the key's
// comment.
func (e Entry) String() string {
	s := e.Key + " "
	if !e.Synced.IsZero() {
		s += SyncedPrefix + config.FormatExpiry(e.Synced) + " "
	}
	s += ownerPrefix + e.GitHubUser
	if e.From != "" {
		s = fromOption + `"` + e.From + `" ` + s
	}
	if !e.Expires.IsZero() {
		s += " " + config.ExpiresPrefix + config.FormatExpiry(e.Expires)
	}
	if e.Withheld {
		s = withheldPrefix + s
	}
	return s
}

// Line formats a cached key line without a source address restriction or
// sync time.
func Line(key, githubUser string, expires time.Time) string {
	return Entry{Key: key, GitHubUser: githubUser, Expires: expires}.String()
}

// ParseLine splits a cached key line produced by Entry.String. ok is false
// when the line carries no owner tag. err is non-nil when it carries an
// expiration, sync time or source address restriction that cannot be
// parsed.
func ParseLine(line string) (e Entry, ok bool, err error) {
	if rest, found := strings.CutPrefix(strings.TrimLeft(line, " \t"), withheldPrefix); found {
		line, e.Withheld = rest, true
	}
	fields := strings.Fields(line)
	start, n := 0, len(fields)
	if n > 0 {
		if v, found := strings.CutPrefix(fields[0], fromOption); found {
			inner, opened := strings.CutPrefix(v, `"`)
			inner, closed := strings.CutSuffix(inner, `"`)
			if !opened || !closed {
				return Entry{}, false, fmt.Errorf("malformed from= option %q", fields[0])
			}
			if e.From, err = config.ParseFrom(inner); err != nil {
				return Entry{}, false, err
			}
			start = 1
		}
	}
	if n > start {
		if v, found := strings.CutPrefix(fields[n-1], config.ExpiresPrefix); found {
			if e.Expires, err = config.ParseExpiry(v); err != nil {
				return Entry{}, false, err
			}
			n--
		}
	}
	if n-start < 3 {
		return e, false, nil
	}
	user, found := strings.CutPrefix(fields[n-1], ownerPrefix)
	if !found || user == "" {
		return e, false, nil
	}
	n--
	// A key is at least "<type> <base64>", so synced= is only recognised
	// after those two fields.
	if n-start >= 3 {
		if v, found := strings.CutPrefix(fields[n-1], SyncedPrefix); found {
			if e.Synced, err = config.ParseExpiry(v); err != nil {
				return Entry{}, false, err
			}
			n--
		}
	}
	e.Key = strings.Join(fields[start:n], " ")
	e.GitHubUser = strings.ToLower(user)
	return e, true, nil
}

// Owner returns the bare key and GitHub user of a cached key line, without
// validating its expiration, sync time or source restriction, so a line
// damaged in those fields can still be attributed. ok is false when the
// line carries no owner tag.
func Owner(line string) (key, githubUser string, ok bool) {
	line = strings.TrimLeft(line, " \t")
	line = strings.TrimPrefix(line, withheldPrefix)
	fields := strings.Fields(line)
	if len(fields) > 0 && strings.HasPrefix(fields[0], fromOption) {
		fields = fields[1:]
	}
	if n := len(fields); n > 0 && strings.HasPrefix(fields[n-1], config.ExpiresPrefix) {
		fields = fields[:n-1]
	}
	n := len(fields)
	if n < 3 {
		return "", "", false
	}
	user, found := strings.CutPrefix(fields[n-1], ownerPrefix)
	if !found || user == "" {
		return "", "", false
	}
	n--
	if n >= 3 && strings.HasPrefix(fields[n-1], SyncedPrefix) {
		n--
	}
	return strings.Join(fields[:n], " "), strings.ToLower(user), true
}

// Clean reports whether every non-blank line of cached data is a line
// that Entry.String could have written: tagged with its owner, with a valid
// expiration, sync time and source restriction, and with a key that starts
// with an SSH key type, so a damaged option or marker can't pass as part of
// the key. Only sync writes the cache, so any other line means it was
// damaged, and decisions that depend on knowing every grant in it must fail
// closed.
func Clean(data []byte) bool {
	for _, text := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(text) == "" {
			continue
		}
		e, ok, err := ParseLine(text)
		if !ok || err != nil || !validKeyType(e.Key) {
			return false
		}
	}
	return true
}

// validKeyType reports whether key starts with an SSH public key type, as
// the keys GitHub serves do (see internal/github).
func validKeyType(key string) bool {
	t, _, _ := strings.Cut(key, " ")
	return strings.HasPrefix(t, "ssh-") || strings.HasPrefix(t, "ecdsa-") || strings.HasPrefix(t, "sk-")
}

// Policy reports, for keys a GitHub user contributes to the Linux user whose
// cache is being read, whether a grant for them still exists and the
// max_stale that applies.
type Policy func(githubUser string) (limit config.MaxStale, granted bool)

// Accepts returns the filter that p applies at now to cached lines tagged
// with their owner: a line is accepted while a grant for its GitHub user
// exists and its sync time is within that grant's max_stale. A nil Policy
// accepts every line.
func (p Policy) Accepts(now time.Time) func(Entry) bool {
	if p == nil {
		return nil
	}
	return func(e Entry) bool {
		limit, granted := p(e.GitHubUser)
		return granted && !limit.Stale(e.Synced, now)
	}
}

// Active returns the lines of cached data that still authorize logins at
// now. Lines whose expiration has passed, whose grant policy no longer has,
// whose sync time is older than policy's max_stale allows, or whose
// expiration, sync time or source address restriction cannot be parsed are
// dropped. These limits are thus enforced at login without contacting
// GitHub or waiting for the next sync, and a damaged restriction never
// turns into unrestricted access. A nil policy disables the grant and
// staleness checks.
//
// Withheld lines are dropped while their key still has live lines with
// different source restrictions. Once only one restriction is left for the
// key, because the conflicting grant expired, went stale or was revoked by
// 'gh-sks remove', they are served again without the withheld marker, so
// the remaining grant does not wait for the next sync. That needs every
// grant in the file to be known, so withheld lines are only ever released
// from a Clean file; any damage keeps them all back until the next sync.
// While a key's live lines still carry different restrictions, none of its
// lines is served, marked as withheld or not.
func Active(data []byte, now time.Time, policy Policy) []byte {
	return ActiveFunc(data, now, policy.Accepts(now))
}

// ActiveFunc is Active with the policy given as a filter of the cached lines
// tagged with their owner; nil accepts them all. A line it refuses neither
// authorizes a login nor conflicts with the key's other lines.
func ActiveFunc(data []byte, now time.Time, accept func(Entry) bool) []byte {
	clean := Clean(data)
	live, restrictions := scanLive(data, now, accept)
	var out []byte
	for _, l := range live {
		text := l.text
		id := l.id
		if id != "" && len(restrictions[id]) > 1 {
			continue
		}
		if l.entry.Withheld {
			if !clean || len(restrictions[id]) != 1 {
				continue
			}
			text = strings.TrimPrefix(strings.TrimLeft(text, " \t"), withheldPrefix)
		}
		out = append(out, text...)
		if !strings.HasSuffix(text, "\n") {
			out = append(out, '\n')
		}
	}
	return out
}

// SyncTimes returns, for each GitHub user with keys in data, the oldest time
// those keys were synced: the one 'gh-sks keys' judges them by. A zero time
// means some of them predate sync tracking (never stale).
func SyncTimes(data []byte) map[string]time.Time {
	out := map[string]time.Time{}
	for _, line := range strings.Split(string(data), "\n") {
		e, ok, err := ParseLine(line)
		if !ok || err != nil {
			continue
		}
		cur, seen := out[e.GitHubUser]
		switch {
		case !seen, e.Synced.IsZero(), !cur.IsZero() && e.Synced.Before(cur):
			out[e.GitHubUser] = e.Synced
		}
	}
	return out
}

// Conflicting returns the key IDs that data grants under more than one
// distinct live from= restriction (no restriction counts as one), where
// accept filters the tagged lines as for ActiveFunc. Active serves none of
// their lines. A withheld key that is not in this set is held back only
// because data is not Clean.
func Conflicting(data []byte, now time.Time, accept func(Entry) bool) map[string]bool {
	_, restrictions := scanLive(data, now, accept)
	out := map[string]bool{}
	for id, r := range restrictions {
		if id != "" && len(r) > 1 {
			out[id] = true
		}
	}
	return out
}

type liveLine struct {
	text  string
	entry Entry
	id    string // key ID, also for untagged lines; "" if unknown
}

// scanLive returns the unexpired lines of data that accept allows (or all,
// if nil) and that may authorize a login, withheld ones included, and the
// distinct restrictions of each key ID.
func scanLive(data []byte, now time.Time, accept func(Entry) bool) ([]liveLine, map[string][]string) {
	var live []liveLine
	restrictions := map[string][]string{} // key ID -> distinct From values
	for _, text := range strings.SplitAfter(string(data), "\n") {
		if strings.TrimSpace(text) == "" {
			continue
		}
		e, ok, err := ParseLine(text)
		if err != nil || (e.Withheld && !ok) || (!e.Expires.IsZero() && !now.Before(e.Expires)) {
			continue
		}
		if ok && accept != nil && !accept(e) {
			continue
		}
		// Other comment lines never authorize a login; don't pass them on.
		if !e.Withheld && strings.HasPrefix(strings.TrimLeft(text, " \t"), "#") {
			continue
		}
		// Untagged lines take part in conflicts too, so an untagged copy
		// of a key can't be served beside a differently restricted one.
		id := KeyID(e.Key)
		if !ok {
			id = untaggedKeyID(text)
		}
		if id != "" && !slices.Contains(restrictions[id], e.From) {
			restrictions[id] = append(restrictions[id], e.From)
		}
		live = append(live, liveLine{text, e, id})
	}
	return live, restrictions
}

// untaggedKeyID returns the key ID of a line without an owner tag, such as
// a hand-added "[from="..."] <type> <base64>" line, or "" if the line does
// not start with an SSH key type after its optional from= option.
func untaggedKeyID(text string) string {
	fields := strings.Fields(text)
	if len(fields) > 0 && strings.HasPrefix(fields[0], fromOption) {
		fields = fields[1:]
	}
	if len(fields) < 2 || !validKeyType(fields[0]) {
		return ""
	}
	return fields[0] + " " + fields[1]
}

// KeyID identifies a public key by its type and base64 blob, ignoring any
// comment, so the same key from different GitHub users compares equal.
func KeyID(key string) string {
	f := strings.Fields(key)
	if len(f) > 2 {
		f = f[:2]
	}
	return strings.Join(f, " ")
}

// Cache is a directory with one file per Linux user.
type Cache struct {
	Dir string
	// UID and GID, when >= 0, are applied to files and directories the cache
	// creates. This keeps the cache writable by the service account when an
	// admin runs a sync as root.
	UID, GID int
}

// ValidUser reports whether name is safe to use as a cache file name.
func ValidUser(name string) bool {
	return name != "" && !strings.HasPrefix(name, ".") && !strings.ContainsAny(name, "/\x00")
}

func (c Cache) path(name string) (string, error) {
	if !ValidUser(name) {
		return "", fmt.Errorf("invalid linux username %q", name)
	}
	return filepath.Join(c.Dir, name), nil
}

// Read returns the cached keys for name, or nil if there are none.
func (c Cache) Read(name string) ([]byte, error) {
	if err := checkDir(c.Dir); err != nil {
		return nil, err
	}
	p, err := c.path(name)
	if err != nil {
		return nil, err
	}
	f, err := openEntry(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// Entries live in a service-writable directory, so bound the read: a
	// huge (possibly sparse) file must not exhaust the memory of sshd's
	// AuthorizedKeysCommand or of an admin's 'gh-sks logins'.
	if fi, err := f.Stat(); err == nil && fi.Size() > MaxEntrySize {
		return nil, fmt.Errorf("cache entry %s: %w", p, ErrTooLarge)
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxEntrySize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxEntrySize {
		return nil, fmt.Errorf("cache entry %s: %w", p, ErrTooLarge)
	}
	return b, nil
}

// Render formats keys as authorized_keys content.
func Render(keys []string) []byte {
	if len(keys) == 0 {
		return nil
	}
	return []byte(strings.Join(keys, "\n") + "\n")
}

// Write replaces the cached keys for name. It reports whether the content
// changed. Writing no keys removes the entry.
func (c Cache) Write(name string, keys []string) (bool, error) {
	if err := checkDir(c.Dir); err != nil {
		return false, err
	}
	p, err := c.path(name)
	if err != nil {
		return false, err
	}
	want := Render(keys)
	// Never write what Read would refuse: that would lock everyone out of
	// the account at login. Keep the current entry and report the error.
	if len(want) > MaxEntrySize {
		return false, fmt.Errorf("cache entry %s: %d bytes of keys: %w", p, len(want), ErrTooLarge)
	}
	have, err := c.Read(name)
	switch {
	case errors.Is(err, ErrNotRegular), errors.Is(err, ErrTooLarge):
		// Replace or remove the bogus entry below. Neither the rename nor
		// the unlink follows it.
	case err != nil:
		return false, err
	case string(have) == string(want):
		return false, nil
	}
	if len(want) == 0 {
		return true, c.Remove(name)
	}
	if err := c.ensureDir(); err != nil {
		return false, err
	}
	return true, atomicfile.Write(p, want, 0o644, c.UID, c.GID, (*os.File).Chown)
}

// Remove deletes the entry for name. Missing entries are not an error.
func (c Cache) Remove(name string) error {
	if err := checkDir(c.Dir); err != nil {
		return err
	}
	p, err := c.path(name)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// Users lists users with cached keys.
func (c Cache) Users() ([]string, error) {
	if err := checkDir(c.Dir); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(c.Dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.Type().IsRegular() && ValidUser(e.Name()) {
			names = append(names, e.Name())
		}
	}
	slices.Sort(names)
	return names, nil
}

func (c Cache) ensureDir() error {
	if fi, err := os.Stat(c.Dir); err == nil && fi.IsDir() {
		return nil
	}
	if err := os.MkdirAll(c.Dir, 0o755); err != nil {
		return err
	}
	if c.UID >= 0 && c.GID >= 0 {
		return os.Chown(c.Dir, c.UID, c.GID)
	}
	return nil
}
