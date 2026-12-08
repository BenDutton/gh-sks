//go:build linux

package legacy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStripFileRejectsSymlinkedSSHDir(t *testing.T) {
	root := t.TempDir()
	realDir := filepath.Join(root, "real-ssh")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	content := "ssh-rsa keep\n" + MarkerBegin + "\nssh-ed25519 drop\n" + MarkerEnd + "\n"
	realAK := filepath.Join(realDir, "authorized_keys")
	if err := os.WriteFile(realAK, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	home := filepath.Join(root, "home")
	if err := os.Mkdir(home, 0o755); err != nil {
		t.Fatal(err)
	}
	sshLink := filepath.Join(home, ".ssh")
	if err := os.Symlink(realDir, sshLink); err != nil {
		t.Fatal(err)
	}

	changed, err := stripFile(filepath.Join(sshLink, "authorized_keys"))
	if err == nil {
		t.Fatal("stripFile on symlinked .ssh = nil, want error")
	}
	if changed {
		t.Error("stripFile reported changed = true on symlinked .ssh")
	}
	got, err := os.ReadFile(realAK)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != content {
		t.Errorf("symlink target was modified: got %q, want %q", got, content)
	}
}

func TestStripFileMissingDirIsIgnored(t *testing.T) {
	changed, err := stripFile(filepath.Join(t.TempDir(), "missing", ".ssh", "authorized_keys"))
	if err != nil {
		t.Fatalf("stripFile on missing dir returned error: %v", err)
	}
	if changed {
		t.Error("stripFile on missing dir reported changed = true")
	}
}
