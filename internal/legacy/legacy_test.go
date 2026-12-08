//go:build unix

package legacy

import (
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
