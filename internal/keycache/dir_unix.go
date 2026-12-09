//go:build unix

package keycache

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// checkDir verifies that dir is a real directory (not a symlink) if it exists.
func checkDir(dir string) error {
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOENT) {
			return nil
		}
		return fmt.Errorf("cache directory %s: %w", dir, err)
	}
	_ = syscall.Close(fd)
	return nil
}

// OpenRegular opens a file in the service-writable state directory for
// reading with the same protections as cache entries: symlinks, FIFOs and
// other non-regular files are rejected with ErrNotRegular.
func OpenRegular(path string) (*os.File, error) { return openEntry(path) }

// openEntry opens a cache entry for reading without following a symlink and
// rejects anything that is not a regular file, so a planted link or FIFO can
// never make a reader disclose or block on another file.
func openEntry(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("cache entry %s is a symlink: %w", path, ErrNotRegular)
		}
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("cache entry %s: %w", path, ErrNotRegular)
	}
	return f, nil
}
