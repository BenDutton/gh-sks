//go:build linux

package main

import (
	"errors"
	"os"
	"path/filepath"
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
