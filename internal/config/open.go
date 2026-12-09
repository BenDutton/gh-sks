package config

import (
	"fmt"
	"os"
	"syscall"
)

// openRegular opens path for reading and fails unless it is a regular file.
// It opens without blocking, so a FIFO planted or left at the path cannot
// hang 'gh-sks keys' (and with it every SSH login) or a sync waiting for a
// writer.
func openRegular(path string) (*os.File, error) {
	fh, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	fi, err := fh.Stat()
	if err != nil {
		fh.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		fh.Close()
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return fh, nil
}
