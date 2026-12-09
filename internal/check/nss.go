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
// getent and id, as sshd does. Where those tools are missing they fall
// back to os/user, but anything the local files can't confirm is returned
// as an error so check reports it as unverified rather than absent.
//
// "--" goes before getent's database argument: with POSIXLY_CORRECT set,
// getent takes a "--" after it as another key and exits 2.

func nssLookupUser(ctx context.Context, name string) (*user.User, error) {
	out, err := exec.CommandContext(ctx, "getent", "--", "passwd", name).Output()
	if errors.Is(err, exec.ErrNotFound) {
		u, err := user.Lookup(name)
		var unknown user.UnknownUserError
		if errors.As(err, &unknown) {
			return nil, fmt.Errorf("not in the local user files, and getent isn't installed to check other account services")
		}
		return u, err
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
	out, err := exec.CommandContext(ctx, "getent", "--", "group", name).Output()
	if errors.Is(err, exec.ErrNotFound) {
		g, err := user.LookupGroup(name)
		var unknown user.UnknownGroupError
		if errors.As(err, &unknown) {
			return nil, fmt.Errorf("group %q is not in the local group file, and getent isn't installed to check other account services", name)
		}
		return g, err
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
		gids, err := u.GroupIds()
		if err == nil {
			err = errors.New("id isn't installed, so only the local group file was checked")
		}
		return gids, err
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

// LookupUser looks name up through the system's account services, as sshd
// does, so LDAP, SSSD and other non-local accounts are found even in
// release (non-cgo) builds. An unknown user yields user.UnknownUserError;
// any other error means the lookup could not be completed.
func LookupUser(ctx context.Context, name string) (*user.User, error) {
	return nssLookupUser(ctx, name)
}

// GroupIDs returns every group ID u belongs to, primary included, through
// the system's account services. When it can only check the local group
// file it returns what it found there along with an error saying so.
func GroupIDs(ctx context.Context, u *user.User) ([]string, error) {
	return nssGroupIDs(ctx, u)
}
