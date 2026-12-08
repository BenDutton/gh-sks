package keycache

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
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

func TestLineRoundTrip(t *testing.T) {
	exp := time.Date(2025, 6, 30, 15, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		expires time.Time
		line    string
	}{
		{time.Time{}, "ssh-ed25519 AAAA github:octocat"},
		{exp, "ssh-ed25519 AAAA github:octocat expires=2025-06-30T15:00:00Z"},
	} {
		if got := Line("ssh-ed25519 AAAA", "octocat", tc.expires); got != tc.line {
			t.Errorf("Line = %q, want %q", got, tc.line)
		}
		key, user, expires, ok, err := ParseLine(tc.line)
		if err != nil || !ok || key != "ssh-ed25519 AAAA" || user != "octocat" || !expires.Equal(tc.expires) {
			t.Errorf("ParseLine(%q) = %q, %q, %v, %v, %v", tc.line, key, user, expires, ok, err)
		}
	}
	if _, _, _, ok, err := ParseLine("ssh-ed25519 AAAA"); ok || err != nil {
		t.Errorf("ParseLine(untagged) ok=%v err=%v", ok, err)
	}
	if _, _, _, _, err := ParseLine("ssh-ed25519 AAAA github:x expires=junk"); err == nil {
		t.Error("ParseLine accepted malformed expiration")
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

	before := string(Active(data, exp.Add(-time.Second)))
	want := "ssh-ed25519 PERM github:alice\n" +
		"ssh-ed25519 TEMP github:bob expires=2025-06-30T15:00:00Z\n" +
		"ssh-rsa LEGACY\n" +
		"ssh-ed25519 NOEOL github:dave\n"
	if before != want {
		t.Errorf("Active(before) = %q, want %q", before, want)
	}

	at := string(Active(data, exp))
	want = "ssh-ed25519 PERM github:alice\nssh-rsa LEGACY\nssh-ed25519 NOEOL github:dave\n"
	if at != want {
		t.Errorf("Active(at expiry) = %q, want %q", at, want)
	}
	if got := Active(nil, exp); len(got) != 0 {
		t.Errorf("Active(nil) = %q", got)
	}
}
