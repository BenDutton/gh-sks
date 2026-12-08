//go:build unix

package setup

import (
	"strings"
	"testing"
)

func TestSSHDConfigIssues(t *testing.T) {
	tests := []struct {
		name   string
		config string
		want   int
	}{
		{"debian default", "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication no\n", 0},
		{"no include", "PasswordAuthentication no\n", 1},
		{"existing command wins", "AuthorizedKeysCommand /bin/other %u\nInclude /etc/ssh/sshd_config.d/*.conf\n", 1},
		{"command after include is fine", "include /etc/ssh/sshd_config.d/*.conf\nAuthorizedKeysCommand /bin/other\n", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := SSHDConfigIssues(strings.NewReader(tt.config)); len(got) != tt.want {
				t.Errorf("issues = %q, want %d", got, tt.want)
			}
		})
	}
}
