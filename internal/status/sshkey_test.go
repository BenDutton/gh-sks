package status

import (
	"crypto/ecdh"
	"crypto/rand"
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

// sshd reads the key where the entry puts it; a valid pair in the comment
// of a malformed entry must not make it count.
func TestValidKeyPosition(t *testing.T) {
	ed := wire([]byte("ssh-ed25519"), make([]byte, 32))
	for _, c := range []struct {
		line string
		want bool
	}{
		{"ssh-ed25519 not-base64!! ssh-ed25519 " + ed + " github:octocat", false},
		{"ssh-rsa " + ed + " ssh-ed25519 " + ed, false},
		{`command="echo a b",no-pty ssh-ed25519 ` + ed + " github:octocat", true},
		{`command="say \"hi there\"" ssh-ed25519 ` + ed, true},
		{`command="unterminated ssh-ed25519 ` + ed, false},
		{"garbage-options junk ssh-ed25519 " + ed, false},
	} {
		if got := validKey(c.line); got != c.want {
			t.Errorf("validKey(%.70q) = %v, want %v", c.line, got, c.want)
		}
	}
}

// ECDSA blobs can keep valid base64 and field lengths yet carry a curve
// name or point sshd rejects.
func TestValidKeyECDSA(t *testing.T) {
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point := priv.PublicKey().Bytes()
	typ := []byte("ecdsa-sha2-nistp256")
	offCurve := append([]byte(nil), point...)
	offCurve[len(offCurve)-1] ^= 1
	for _, c := range []struct {
		name string
		blob string
		want bool
	}{
		{"valid", wire(typ, []byte("nistp256"), point), true},
		{"bogus curve and point", wire(typ, []byte("bogus"), []byte("x")), false},
		{"curve for another type", wire(typ, []byte("nistp384"), point), false},
		{"point off the curve", wire(typ, []byte("nistp256"), offCurve), false},
		{"compressed point", wire(typ, []byte("nistp256"), append([]byte{2}, point[1:33]...)), false},
		{"sk valid", wire([]byte("sk-ecdsa-sha2-nistp256@openssh.com"), []byte("nistp256"), point, []byte("ssh:")), true},
	} {
		t.Run(c.name, func(t *testing.T) {
			typName := "ecdsa-sha2-nistp256"
			if strings.HasPrefix(c.name, "sk") {
				typName = "sk-ecdsa-sha2-nistp256@openssh.com"
			}
			if got := validKey(typName + " " + c.blob + " github:octocat"); got != c.want {
				t.Errorf("validKey = %v, want %v", got, c.want)
			}
		})
	}
}

// sshd rejects an entry whose options it does not know, or whose value
// option lacks a quoted value, so its key authorizes nothing.
func TestValidKeyOptions(t *testing.T) {
	ed := " ssh-ed25519 " + wire([]byte("ssh-ed25519"), make([]byte, 32)) + " github:octocat"
	for _, c := range []struct {
		opts string
		want bool
	}{
		{"restrict", true},
		{"no-pty,no-port-forwarding", true},
		{"NO-PTY", true},
		{`from="10.0.0.0/8,192.168.0.1",command="echo a,b"`, true},
		{`restrict,command="say \"x, y\""`, true},
		{"bogus-option", false},
		{"no-pty,bogus", false},
		{"from=10.0.0.1", false}, // value must be quoted
		{`restrict="x"`, false},  // flag given a value
		{`command`, false},       // value option without a value
		{"no-pty,", false},       // empty option
	} {
		if got := validKey(c.opts + ed); got != c.want {
			t.Errorf("validKey with options %q = %v, want %v", c.opts, got, c.want)
		}
	}
}
