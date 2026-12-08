//go:build unix

package keycache

import (
	"errors"
	"fmt"
	"io/fs"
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
