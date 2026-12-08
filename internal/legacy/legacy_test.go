//go:build unix

package legacy

import (
	"bytes"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestStrip(t *testing.T) {
	tests := []struct{ name, in, want string }{
		{"no block", "ssh-rsa manual\n", "ssh-rsa manual\n"},
		{
			"block after manual keys",
			"ssh-rsa manual\n\n" + MarkerBegin + "\n# x\nssh-ed25519 k github:a\n" + MarkerEnd + "\n",
			"ssh-rsa manual\n",
		},
		{
			"keys after block kept",
			MarkerBegin + "\nk\n" + MarkerEnd + "\nssh-rsa after\n",
			"ssh-rsa after\n",
		},
		{"only block", MarkerBegin + "\nk\n" + MarkerEnd + "\n\n", ""},
		{"unterminated block", "a\n" + MarkerBegin + "\nk\n", "a\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Strip(tt.in); got != tt.want {
				t.Errorf("Strip = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestParsePasswdAuthorizedKeys(t *testing.T) {
	input := strings.Join([]string{
		"root:x:0:0:root:/root:/bin/bash",
		"deploy:x:1001:1001::/srv/deploy:/bin/bash",
		"gh-sks:x:999:999::/nonexistent:/usr/sbin/nologin",
		"nobody:x:65534:65534::/:/usr/sbin/nologin",
		"dup:x:1002:1002::/srv/deploy:/bin/bash",
	}, "\n")
	got := ParsePasswdAuthorizedKeys(strings.NewReader(input))
	want := []string{"/root/.ssh/authorized_keys", "/srv/deploy/.ssh/authorized_keys"}
	if !slices.Equal(got, want) {
		t.Errorf("ParsePasswdAuthorizedKeys = %q, want %q", got, want)
	}
}

func TestStripPathsRejectsOversizedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "authorized_keys")
	block := MarkerBegin + "\nssh-ed25519 AAAA github:alice\n" + MarkerEnd + "\n"
	content := append([]byte(block), bytes.Repeat([]byte("a"), maxAuthorizedKeysBytes)...)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	err := StripPaths([]string{path}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("StripPaths err = %v, want oversized error", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, content) {
		t.Errorf("oversized file was modified")
	}
}
