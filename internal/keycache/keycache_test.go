package keycache

import (
	"errors"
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
