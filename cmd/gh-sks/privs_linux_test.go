//go:build linux

package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
)

func TestAsUserDropsAndRestoresRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	const nobody = 65534
	rootOnly := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(rootOnly, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	sentinel := errors.New("from fn")
	err := asUser(nobody, nobody, func() error {
		if os.Geteuid() != nobody || os.Getegid() != nobody {
			t.Errorf("inside: euid=%d egid=%d, want %d", os.Geteuid(), os.Getegid(), nobody)
		}
		if g, _ := syscall.Getgroups(); len(g) != 0 {
			t.Errorf("inside: supplementary groups %v, want none", g)
		}
		if _, err := os.ReadFile(rootOnly); !errors.Is(err, os.ErrPermission) {
			t.Errorf("inside: reading root-only file err=%v, want permission denied", err)
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Errorf("asUser = %v, want fn's error", err)
	}
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Errorf("after: euid=%d egid=%d, want root", os.Geteuid(), os.Getegid())
	}
	if _, err := os.ReadFile(rootOnly); err != nil {
		t.Errorf("after: reading root-only file: %v", err)
	}
}

// asUser must restore the caller's own effective gid and groups, not a
// hard-coded root group (e.g. when run as 'sudo -g somegroup').
func TestAsUserRestoresOriginalGroup(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	origGID := os.Getegid()
	origGroups, err := syscall.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	const callerGID = 4242
	callerGroups := []int{4243, 4244}
	if err := syscall.Setgroups(callerGroups); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Setresgid(-1, callerGID, -1); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = syscall.Setresgid(-1, origGID, -1)
		_ = syscall.Setgroups(origGroups)
	})

	if err := asUser(65534, 65534, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 {
		t.Errorf("euid = %d, want 0", os.Geteuid())
	}
	if got := os.Getegid(); got != callerGID {
		t.Errorf("egid = %d, want caller's %d", got, callerGID)
	}
	if got, _ := syscall.Getgroups(); !slices.Equal(got, callerGroups) {
		t.Errorf("groups = %v, want caller's %v", got, callerGroups)
	}
}
