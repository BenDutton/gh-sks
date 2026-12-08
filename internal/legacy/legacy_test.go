//go:build unix

package legacy

import "testing"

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
