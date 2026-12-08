//go:build linux

package legacy

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// stripFile removes managed blocks from path while pinning the parent
// directory fd with O_DIRECTORY|O_NOFOLLOW and performing all reads, temp
// writes, and renames relative to that descriptor so a user cannot swap the
// parent directory with a symlink mid-operation.
func stripFile(path string) (bool, error) {
	dir := filepath.Dir(path)
	base := filepath.Base(path)

	dirfd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ENOTDIR) {
			return false, nil
		}
		return false, fmt.Errorf("cannot safely inspect %s: %w", dir, err)
	}
	defer syscall.Close(dirfd)

	fd, err := syscall.Openat(dirfd, base, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return false, nil
		}
		return false, fmt.Errorf("cannot safely open %s: %w", path, err)
	}
	f := os.NewFile(uintptr(fd), path)
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return false, err
	}
	if !fi.Mode().IsRegular() {
		f.Close()
		return false, nil
	}
	data, err := io.ReadAll(f)
	f.Close()
	if err != nil {
		return false, err
	}
	if !HasBlock(string(data)) {
		return false, nil
	}

	uid, gid := -1, -1
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		uid, gid = int(st.Uid), int(st.Gid)
	}
	stripped := []byte(Strip(string(data)))

	tmpName, tmpFile, err := createTempAt(dirfd, base)
	if err != nil {
		return false, err
	}
	cleanup := func() {
		_ = tmpFile.Close()
		_ = syscall.Unlinkat(dirfd, tmpName)
	}
	if _, err := tmpFile.Write(stripped); err != nil {
		cleanup()
		return false, err
	}
	if err := tmpFile.Chmod(fi.Mode().Perm()); err != nil {
		cleanup()
		return false, err
	}
	if uid >= 0 && gid >= 0 {
		if err := tmpFile.Chown(uid, gid); err != nil {
			cleanup()
			return false, err
		}
	}
	if err := tmpFile.Sync(); err != nil {
		cleanup()
		return false, err
	}
	if err := tmpFile.Close(); err != nil {
		_ = syscall.Unlinkat(dirfd, tmpName)
		return false, err
	}
	if err := syscall.Renameat(dirfd, tmpName, dirfd, base); err != nil {
		_ = syscall.Unlinkat(dirfd, tmpName)
		return false, err
	}
	return true, nil
}

func createTempAt(dirfd int, base string) (string, *os.File, error) {
	var rnd [8]byte
	for i := 0; i < 32; i++ {
		if _, err := rand.Read(rnd[:]); err != nil {
			return "", nil, err
		}
		name := fmt.Sprintf(".%s.tmp-%s", base, hex.EncodeToString(rnd[:]))
		fd, err := syscall.Openat(dirfd, name, syscall.O_RDWR|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
		if err == syscall.EEXIST {
			continue
		}
		if err != nil {
			return "", nil, err
		}
		return name, os.NewFile(uintptr(fd), name), nil
	}
	return "", nil, fmt.Errorf("creating temp file for %s: too many collisions", base)
}
