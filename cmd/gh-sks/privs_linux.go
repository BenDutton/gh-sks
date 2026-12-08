//go:build linux

package main

import (
	"errors"
	"fmt"
	"syscall"
)

// asUser runs fn with the effective uid/gid of uid/gid and no supplementary
// groups, then restores the caller's original effective uid, gid and groups.
// The real and saved IDs are left alone (root) so the switch is reversible.
// On Linux, Go applies these calls to every thread.
//
// If the original credentials cannot be restored the process panics, since
// continuing with unknown credentials would be unsafe.
func asUser(uid, gid int, fn func() error) (err error) {
	euid, egid := syscall.Geteuid(), syscall.Getegid()
	groups, err := syscall.Getgroups()
	if err != nil {
		return fmt.Errorf("reading supplementary groups: %w", err)
	}
	if err := syscall.Setgroups(nil); err != nil {
		return fmt.Errorf("clearing supplementary groups: %w", err)
	}
	restoreGroups := func() {
		if rerr := syscall.Setgroups(groups); rerr != nil {
			panic(fmt.Sprintf("gh-sks: restoring supplementary groups: %v", rerr))
		}
	}
	if err := syscall.Setresgid(-1, gid, -1); err != nil {
		restoreGroups()
		return fmt.Errorf("switching to gid %d: %w", gid, err)
	}
	if err := syscall.Setresuid(-1, uid, -1); err != nil {
		if rerr := syscall.Setresgid(-1, egid, -1); rerr != nil {
			panic(fmt.Sprintf("gh-sks: restoring gid: %v", rerr))
		}
		restoreGroups()
		return fmt.Errorf("switching to uid %d: %w", uid, err)
	}
	defer func() {
		// Regain the original euid (root) first: only it may change the gid.
		rerr := errors.Join(syscall.Setresuid(-1, euid, -1), syscall.Setresgid(-1, egid, -1))
		if rerr != nil {
			panic(fmt.Sprintf("gh-sks: restoring original credentials: %v", rerr))
		}
		restoreGroups()
	}()
	return fn()
}
