//go:build unix

package syncstate

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
)

// readRegular reads path without following a symlink and rejects anything
// that is not a regular file. The state directory is writable by the service
// account, so a planted FIFO must not block status (which reads this while
// holding the cache lock) or sync.
func readRegular(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%s is a symlink, not a regular file", path)
		}
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	// The service account can replace this file with a huge (possibly
	// sparse) one; check the size and bound the read so it cannot exhaust
	// memory while status holds the cache lock.
	if fi.Size() > MaxSize {
		return nil, fmt.Errorf("%s: %w", path, ErrTooLarge)
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxSize {
		return nil, fmt.Errorf("%s: %w", path, ErrTooLarge)
	}
	return b, nil
}
