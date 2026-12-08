//go:build !linux

package main

import "errors"

// asUser is only implemented on Linux, the platform gh-sks supports.
func asUser(uid, gid int, fn func() error) error {
	return errors.New("switching to the gh-sks service account is only supported on Linux")
}
