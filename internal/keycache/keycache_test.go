package keycache

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/BenDutton/gh-sks/internal/config"
)

func TestCache(t *testing.T) {
	c := Cache{Dir: filepath.Join(t.TempDir(), "keys"), UID: -1, GID: -1}

	if got, err := c.Read("missing"); err != nil || got != nil {
		t.Fatalf("Read(missing) = %q, %v", got, err)
	}
	if changed, err := c.Write("alice", []string{"ssh-ed25519 A", "ssh-rsa B"}); err != nil || !changed {
		t.Fatalf("Write = %v, %v", changed, err)
	}
	if changed, err := c.Write("alice", []string{"ssh-ed25519 A", "ssh-rsa B"}); err != nil || changed {
		t.Fatalf("Write unchanged = %v, %v", changed, err)
	}
	if got, err := c.Read("alice"); err != nil || string(got) != "ssh-ed25519 A\nssh-rsa B\n" {
		t.Errorf("Read = %q, %v", got, err)
	}
	if _, err := c.Write("bob", []string{"ssh-ed25519 C"}); err != nil {
		t.Fatal(err)
	}
	users, err := c.Users()
	if err != nil || !slices.Equal(users, []string{"alice", "bob"}) {
		t.Errorf("Users = %q, %v", users, err)
	}
	// Empty keys remove the entry.
	if changed, err := c.Write("alice", nil); err != nil || !changed {
		t.Fatalf("Write empty = %v, %v", changed, err)
	}
	if got, err := c.Read("alice"); err != nil || got != nil {
		t.Errorf("Read after empty = %q, %v", got, err)
	}
	for _, bad := range []string{"", ".", "..", ".hidden", "a/b", "a\x00b"} {
		if _, err := c.Write(bad, []string{"k"}); err == nil {
			t.Errorf("Write(%q) succeeded, want error", bad)
		}
	}
}

func TestCacheRejectsSymlinkDir(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "keys")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	c := Cache{Dir: link, UID: -1, GID: -1}
	if _, err := c.Users(); err == nil {
		t.Error("Users() succeeded on symlink dir, want error")
	}
	if _, err := c.Write("alice", []string{"ssh-ed25519 A"}); err == nil {
		t.Error("Write() succeeded on symlink dir, want error")
	}
	if err := c.Remove("alice"); err == nil {
		t.Error("Remove() succeeded on symlink dir, want error")
	}
}

func TestCacheNeverFollowsSymlinkedEntry(t *testing.T) {
	root := t.TempDir()
	secret := filepath.Join(root, "secret")
	if err := os.WriteFile(secret, []byte("  root-only  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := Cache{Dir: filepath.Join(root, "keys"), UID: -1, GID: -1}
	if err := os.Mkdir(c.Dir, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(c.Dir, "alice")
	plant := func() {
		t.Helper()
		os.Remove(link)
		if err := os.Symlink(secret, link); err != nil {
			t.Fatal(err)
		}
	}
	secretUnchanged := func() {
		t.Helper()
		if b, _ := os.ReadFile(secret); string(b) != "  root-only  \n" {
			t.Errorf("symlink target modified: %q", b)
		}
	}

	plant()
	if b, err := c.Read("alice"); !errors.Is(err, ErrNotRegular) || b != nil {
		t.Errorf("Read = %q, %v; want nil, ErrNotRegular", b, err)
	}

	if _, err := c.Write("alice", []string{"ssh-ed25519 A"}); err != nil {
		t.Fatalf("Write over symlink: %v", err)
	}
	if fi, err := os.Lstat(link); err != nil || !fi.Mode().IsRegular() {
		t.Errorf("entry after Write: %v, %v; want regular file", fi, err)
	}
	secretUnchanged()

	plant()
	if _, err := c.Write("alice", nil); err != nil {
		t.Fatalf("Write(nil) over symlink: %v", err)
	}
	if _, err := os.Lstat(link); !os.IsNotExist(err) {
		t.Errorf("entry after Write(nil): err=%v, want removed", err)
	}
	secretUnchanged()
}

func TestLineRoundTrip(t *testing.T) {
	exp := time.Date(2025, 6, 30, 15, 0, 0, 0, time.UTC)
	synced := time.Date(2025, 6, 29, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		synced, expires time.Time
		line            string
	}{
		{time.Time{}, time.Time{}, "ssh-ed25519 AAAA github:octocat"},
		{time.Time{}, exp, "ssh-ed25519 AAAA github:octocat expires=2025-06-30T15:00:00Z"},
		{synced, time.Time{}, "ssh-ed25519 AAAA synced=2025-06-29T12:00:00Z github:octocat"},
		{synced, exp, "ssh-ed25519 AAAA synced=2025-06-29T12:00:00Z github:octocat expires=2025-06-30T15:00:00Z"},
	} {
		in := Entry{Key: "ssh-ed25519 AAAA", GitHubUser: "octocat", Synced: tc.synced, Expires: tc.expires}
		if got := Line(in); got != tc.line {
			t.Errorf("Line = %q, want %q", got, tc.line)
		}
		e, ok, err := ParseLine(tc.line)
		if err != nil || !ok || e.Key != in.Key || e.GitHubUser != "octocat" || !e.Expires.Equal(tc.expires) || !e.Synced.Equal(tc.synced) {
			t.Errorf("ParseLine(%q) = %+v, %v, %v", tc.line, e, ok, err)
		}
	}
	if _, ok, err := ParseLine("ssh-ed25519 AAAA"); ok || err != nil {
		t.Errorf("ParseLine(untagged) ok=%v err=%v", ok, err)
	}
	for _, bad := range []string{
		"ssh-ed25519 AAAA github:x expires=junk",
		"ssh-ed25519 AAAA synced=junk github:x",
	} {
		if _, _, err := ParseLine(bad); err == nil {
			t.Errorf("ParseLine(%q) accepted a malformed timestamp", bad)
		}
	}
}

// legacyParseLine is ParseLine as released before sync times were recorded.
// Downgraded installs parse the cache with it.
func legacyParseLine(line string) (key, githubUser string, expires time.Time, ok bool, err error) {
	fields := strings.Fields(line)
	n := len(fields)
	if n > 0 {
		if v, found := strings.CutPrefix(fields[n-1], config.ExpiresPrefix); found {
			if expires, err = config.ParseExpiry(v); err != nil {
				return "", "", time.Time{}, false, err
			}
			n--
		}
	}
	if n < 3 {
		return "", "", expires, false, nil
	}
	user, found := strings.CutPrefix(fields[n-1], ownerPrefix)
	if !found || user == "" {
		return "", "", expires, false, nil
	}
	return strings.Join(fields[:n-1], " "), strings.ToLower(user), expires, true, nil
}

func TestLegacyParserReadsSyncedLines(t *testing.T) {
	exp := time.Date(2025, 6, 30, 15, 0, 0, 0, time.UTC)
	synced := time.Date(2025, 6, 29, 12, 0, 0, 0, time.UTC)
	for _, expires := range []time.Time{{}, exp} {
		line := Line(Entry{Key: "ssh-ed25519 AAAA", GitHubUser: "octocat", Synced: synced, Expires: expires})
		key, user, gotExp, ok, err := legacyParseLine(line)
		// The old parser must still find the owner and the expiration; it
		// sees synced= as part of the key's comment.
		if err != nil || !ok || user != "octocat" || !gotExp.Equal(expires) ||
			key != "ssh-ed25519 AAAA synced=2025-06-29T12:00:00Z" {
			t.Errorf("legacyParseLine(%q) = %q, %q, %v, %v, %v", line, key, user, gotExp, ok, err)
		}
		// When an old version preserves that key during an outage it writes
		// it back as "<key> github:<user> [expires=...]", which the current
		// parser reads as the original entry.
		back := key + " " + ownerPrefix + user
		if !gotExp.IsZero() {
			back += " " + config.ExpiresPrefix + config.FormatExpiry(gotExp)
		}
		if back != line {
			t.Errorf("legacy round trip = %q, want %q", back, line)
		}
	}
}

func TestActive(t *testing.T) {
	exp := time.Date(2025, 6, 30, 15, 0, 0, 0, time.UTC)
	data := []byte("ssh-ed25519 PERM github:alice\n" +
		"ssh-ed25519 TEMP github:bob expires=2025-06-30T15:00:00Z\n" +
		"ssh-ed25519 BAD github:carol expires=junk\n" +
		"ssh-ed25519 ZERO github:erin expires=0001-01-01T00:00:00Z\n" +
		"ssh-rsa LEGACY\n" +
		"ssh-ed25519 NOEOL github:dave")

	before := string(Active(data, exp.Add(-time.Second), nil))
	want := "ssh-ed25519 PERM github:alice\n" +
		"ssh-ed25519 TEMP github:bob expires=2025-06-30T15:00:00Z\n" +
		"ssh-rsa LEGACY\n" +
		"ssh-ed25519 NOEOL github:dave\n"
	if before != want {
		t.Errorf("Active(before) = %q, want %q", before, want)
	}

	at := string(Active(data, exp, nil))
	want = "ssh-ed25519 PERM github:alice\nssh-rsa LEGACY\nssh-ed25519 NOEOL github:dave\n"
	if at != want {
		t.Errorf("Active(at expiry) = %q, want %q", at, want)
	}
	if got := Active(nil, exp, nil); len(got) != 0 {
		t.Errorf("Active(nil) = %q", got)
	}
}

func TestActiveMaxStale(t *testing.T) {
	synced := time.Date(2025, 6, 30, 12, 0, 0, 0, time.UTC)
	data := []byte("ssh-ed25519 DAY synced=2025-06-30T12:00:00Z github:day\n" +
		"ssh-ed25519 OFF synced=2025-06-30T12:00:00Z github:off\n" +
		"ssh-ed25519 OLD github:day\n" +
		"ssh-ed25519 BADSYNC synced=junk github:day\n")
	limits := func(gh string) (config.MaxStale, bool) {
		if gh == "off" {
			return config.MaxStaleOff, true
		}
		return config.MaxStale(24 * time.Hour), true
	}

	before := string(Active(data, synced.Add(24*time.Hour-time.Second), limits))
	want := "ssh-ed25519 DAY synced=2025-06-30T12:00:00Z github:day\n" +
		"ssh-ed25519 OFF synced=2025-06-30T12:00:00Z github:off\n" +
		"ssh-ed25519 OLD github:day\n"
	if before != want {
		t.Errorf("Active(before cutoff) = %q, want %q", before, want)
	}
	// At the cutoff the 24h key is withheld. "off" never expires, and a
	// line cached before sync times were recorded stays fresh.
	at := string(Active(data, synced.Add(24*time.Hour), limits))
	want = "ssh-ed25519 OFF synced=2025-06-30T12:00:00Z github:off\n" +
		"ssh-ed25519 OLD github:day\n"
	if at != want {
		t.Errorf("Active(at cutoff) = %q, want %q", at, want)
	}
}

// Keys whose grant the policy no longer has are withheld however fresh they
// are; untagged lines cannot be attributed and are left alone.
func TestActiveWithholdsUngranted(t *testing.T) {
	now := time.Date(2025, 6, 30, 12, 0, 0, 0, time.UTC)
	data := []byte("ssh-ed25519 KEEP synced=2025-06-30T12:00:00Z github:kept\n" +
		"ssh-ed25519 GONE synced=2025-06-30T12:00:00Z github:gone\n" +
		"ssh-rsa UNTAGGED\n")
	policy := func(gh string) (config.MaxStale, bool) { return config.MaxStaleOff, gh != "gone" }
	want := "ssh-ed25519 KEEP synced=2025-06-30T12:00:00Z github:kept\nssh-rsa UNTAGGED\n"
	if got := string(Active(data, now, policy)); got != want {
		t.Errorf("Active = %q, want %q", got, want)
	}
}

func TestReadRejectsOversizedEntry(t *testing.T) {
	c := Cache{Dir: filepath.Join(t.TempDir(), "keys"), UID: -1, GID: -1}
	if err := os.MkdirAll(c.Dir, 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(c.Dir, "alice"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(MaxEntrySize + 1); err != nil { // sparse
		t.Fatal(err)
	}
	f.Close()
	if _, err := c.Read("alice"); !errors.Is(err, ErrTooLarge) {
		t.Errorf("Read(oversized) err = %v, want ErrTooLarge", err)
	}
	// Write replaces it rather than failing.
	if changed, err := c.Write("alice", []string{"ssh-ed25519 A"}); err != nil || !changed {
		t.Fatalf("Write over oversized = %v, %v", changed, err)
	}
	if got, err := c.Read("alice"); err != nil || string(got) != "ssh-ed25519 A\n" {
		t.Errorf("Read after Write = %q, %v", got, err)
	}
}

// Write refuses content Read would reject, keeping the current entry, so a
// sync can never leave sshd an entry it cannot read.
func TestWriteRejectsOversizedContent(t *testing.T) {
	c := Cache{Dir: filepath.Join(t.TempDir(), "keys"), UID: -1, GID: -1}
	if _, err := c.Write("alice", []string{"ssh-ed25519 A"}); err != nil {
		t.Fatal(err)
	}
	big := []string{"ssh-ed25519 " + strings.Repeat("A", MaxEntrySize)}
	if changed, err := c.Write("alice", big); !errors.Is(err, ErrTooLarge) || changed {
		t.Errorf("Write(oversized) = %v, %v; want ErrTooLarge", changed, err)
	}
	if got, err := c.Read("alice"); err != nil || string(got) != "ssh-ed25519 A\n" {
		t.Errorf("entry after rejected write = %q, %v", got, err)
	}
}
