//go:build unix

package keysync

import (
	"context"
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"
)

// lockPollInterval is how often waitLock retries a contended lock.
const lockPollInterval = 20 * time.Millisecond

// openLockFile opens (creating if needed) a lock file. It is opened read-only
// with O_NOFOLLOW so a lock file created by root stays usable by the service
// user and cannot be redirected via a symlink. O_NONBLOCK keeps a FIFO
// planted at path from blocking the open, so the regular-file check below
// can reject it; it does not affect flock.
func openLockFile(path string, uid, gid int) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o644)
	if err != nil {
		return nil, fmt.Errorf("opening lock file: %w", err)
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("stating lock file: %w", err)
	}
	if !fi.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("lock file %s is not a regular file", path)
	}
	if uid >= 0 && gid >= 0 {
		_ = f.Chown(uid, gid)
	}
	return f, nil
}

func unlocker(f *os.File) func() {
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}
}

// acquireLock takes an exclusive, non-blocking flock.
func acquireLock(path string, uid, gid int) (func(), error) {
	f, err := openLockFile(path, uid, gid)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrLocked
		}
		return nil, fmt.Errorf("locking %s: %w", path, err)
	}
	return unlocker(f), nil
}

// waitLock takes an exclusive flock, waiting until it is free or ctx is done.
func waitLock(ctx context.Context, path string, uid, gid int) (func(), error) {
	f, err := openLockFile(path, uid, gid)
	if err != nil {
		return nil, err
	}
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return unlocker(f), nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			f.Close()
			return nil, fmt.Errorf("locking %s: %w", path, err)
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, fmt.Errorf("waiting for lock %s: %w", path, ctx.Err())
		case <-time.After(lockPollInterval):
		}
	}
}

// ReadLock takes a shared flock on the cache lock so a reader sees the cache
// and the fingerprint history as one sync left them, not half-way through a
// commit. It never creates the lock file: if it does not exist, no sync or
// remove has run and there is nothing to wait for. It gives up after
// timeout and returns ErrLocked, so a stuck holder cannot hang the reader.
// Like openLockFile it never follows a symlink or blocks on a FIFO.
func ReadLock(ctx context.Context, path string, timeout time.Duration) (func(), error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return func() {}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("opening lock file: %w", err)
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("lock file %s is not a regular file", path)
	}
	deadline := time.After(timeout)
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB)
		if err == nil {
			return unlocker(f), nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			f.Close()
			return nil, fmt.Errorf("locking %s: %w", path, err)
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, ctx.Err()
		case <-deadline:
			f.Close()
			return nil, ErrLocked
		case <-time.After(lockPollInterval):
		}
	}
}
