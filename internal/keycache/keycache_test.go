package keycache

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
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
