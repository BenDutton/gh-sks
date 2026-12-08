package check

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"os/user"
	"strings"
)

// Release binaries are built without cgo, so os/user only reads
// /etc/passwd and /etc/group. These lookups go through the system's
// configured account services (NSS: LDAP, SSSD, systemd-homed, ...) with
// getent and id, as sshd does, and fall back to os/user where those tools
// are missing.

func nssLookupUser(ctx context.Context, name string) (*user.User, error) {
	out, err := exec.CommandContext(ctx, "getent", "passwd", "--", name).Output()
	if errors.Is(err, exec.ErrNotFound) {
		return user.Lookup(name)
	}
	if exitCode(err) == 2 { // getent: key not found
		return nil, user.UnknownUserError(name)
	}
	if err != nil {
		return nil, fmt.Errorf("getent passwd: %w", err)
	}
	f := strings.Split(strings.TrimSpace(firstLine(out)), ":")
	if len(f) < 4 || f[0] != name {
		return nil, fmt.Errorf("getent passwd: unexpected output %q", firstLine(out))
	}
	return &user.User{Username: f[0], Uid: f[2], Gid: f[3]}, nil
}

func nssLookupGroup(ctx context.Context, name string) (*user.Group, error) {
	out, err := exec.CommandContext(ctx, "getent", "group", "--", name).Output()
	if errors.Is(err, exec.ErrNotFound) {
		return user.LookupGroup(name)
	}
	if exitCode(err) == 2 {
		return nil, user.UnknownGroupError(name)
	}
	if err != nil {
		return nil, fmt.Errorf("getent group: %w", err)
	}
	f := strings.Split(strings.TrimSpace(firstLine(out)), ":")
	if len(f) < 3 || f[0] != name {
		return nil, fmt.Errorf("getent group: unexpected output %q", firstLine(out))
	}
	return &user.Group{Name: f[0], Gid: f[2]}, nil
}

// nssGroupIDs returns every group ID u belongs to, primary included.
func nssGroupIDs(ctx context.Context, u *user.User) ([]string, error) {
	out, err := exec.CommandContext(ctx, "id", "-G", "--", u.Username).Output()
	if errors.Is(err, exec.ErrNotFound) {
		return u.GroupIds()
	}
	if err != nil {
		return nil, fmt.Errorf("id -G: %w", err)
	}
	return strings.Fields(string(out)), nil
}

func exitCode(err error) int {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return -1
}

func firstLine(b []byte) string {
	s, _, _ := strings.Cut(string(b), "\n")
	return s
}
