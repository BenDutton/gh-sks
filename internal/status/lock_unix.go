//go:build unix

package status

import (
	"context"
	"errors"
	"os"
	"syscall"
	"time"
)

// sharedLocks takes shared flocks on each path in order, sharing one wait
// budget. Writers hold them exclusively: sync holds the sync lock for its
// whole run (caches and state file) and the cache lock while committing;
// 'gh-sks remove' holds the cache lock while editing the config and cache.
// Taking them in the same order as sync avoids deadlock.
//
// consistent is false only when a writer still held a lock at the deadline.
// A missing or unusable lock file means there is nothing to wait for, since
// status must still report something. Lock files are never created here, so
// an unprivileged status run never writes to the state directory.
func sharedLocks(ctx context.Context, wait time.Duration, paths ...string) (release func(), consistent bool) {
	deadline := time.Now().Add(wait)
	var held []*os.File
	release = func() {
		for i := len(held) - 1; i >= 0; i-- {
			_ = syscall.Flock(int(held[i].Fd()), syscall.LOCK_UN)
			held[i].Close()
		}
	}
	for _, path := range paths {
		f, ok := sharedLock(ctx, path, deadline)
		if !ok {
			release()
			return func() {}, false
		}
		if f != nil {
			held = append(held, f)
		}
	}
	return release, true
}

// sharedLock returns the locked file, or nil when there is no usable lock
// file. ok is false when a writer still held the lock at the deadline.
func sharedLock(ctx context.Context, path string, deadline time.Time) (f *os.File, ok bool) {
	if path == "" {
		return nil, true
	}
	// O_NONBLOCK so a FIFO planted at the path cannot block the open.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, true
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, true
	}
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB)
		if err == nil {
			return f, true
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			f.Close()
			return nil, true
		}
		if !time.Now().Before(deadline) {
			f.Close()
			return nil, false
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, false
		case <-time.After(100 * time.Millisecond):
		}
	}
}
