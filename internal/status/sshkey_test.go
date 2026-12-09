package status

import (
	"encoding/base64"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func wire(parts ...[]byte) string {
	var b []byte
	for _, p := range parts {
		b = binary.BigEndian.AppendUint32(b, uint32(len(p)))
		b = append(b, p...)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func TestValidKey(t *testing.T) {
	ed := wire([]byte("ssh-ed25519"), make([]byte, 32))
	rsa := wire([]byte("ssh-rsa"), []byte{1, 0, 1}, make([]byte, 257))
	for _, c := range []struct {
		line string
		want bool
	}{
		{"ssh-ed25519 " + ed + " github:octocat", true},
		{"ssh-rsa " + rsa + " github:octocat", true},
		{`restrict,command="x" ssh-ed25519 ` + ed + " comment", true},
		{"ssh-rsa " + ed + " github:octocat", false}, // type mismatch
		{"ssh-ed25519 " + wire([]byte("ssh-ed25519"), make([]byte, 31)) + " x", false},
		{"ssh-ed25519 " + wire([]byte("ssh-ed25519"), make([]byte, 32), []byte("extra")) + " x", false},
		{"ssh-rsa " + wire([]byte("ssh-rsa"), []byte{1, 0, 1}) + " x", false}, // no modulus
		{"ssh-ed25519 not-base64!! github:octocat", false},
		{"ssh-ed25519 github:octocat", false},
	} {
		if got := validKey(c.line); got != c.want {
			t.Errorf("validKey(%.60q) = %v, want %v", c.line, got, c.want)
		}
	}

	// Truncated at a 4-character boundary, the base64 still decodes and
	// the type prefix is intact; the length fields must catch it.
	cut := rsa[:len(rsa)/2/4*4]
	if _, err := base64.StdEncoding.DecodeString(cut); err != nil {
		t.Fatalf("test setup: truncated key does not decode: %v", err)
	}
	if validKey("ssh-rsa " + cut + " github:octocat") {
		t.Error("truncated key accepted")
	}
	if !strings.HasPrefix(cut, rsa[:20]) {
		t.Fatal("test setup")
	}
}

// Keys made by ssh-keygen must be accepted, so the field counts match what
// OpenSSH actually writes.
func TestValidKeyAcceptsGeneratedKeys(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}
	dir := t.TempDir()
	for _, typ := range []string{"ed25519", "rsa", "ecdsa"} {
		key := filepath.Join(dir, typ)
		if out, err := exec.Command("ssh-keygen", "-q", "-t", typ, "-N", "", "-f", key).CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen -t %s: %v: %s", typ, err, out)
		}
		pub, err := os.ReadFile(key + ".pub")
		if err != nil {
			t.Fatal(err)
		}
		if line := strings.TrimSpace(string(pub)); !validKey(line + " github:octocat") {
			t.Errorf("generated %s key rejected: %s", typ, line)
		}
	}
}
