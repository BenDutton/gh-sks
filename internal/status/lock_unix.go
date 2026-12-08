//go:build unix

package status

import (
	"context"
	"errors"
	"os"
	"syscall"
	"time"
)

// sharedSyncLock takes a shared flock on the sync lock file, waiting up to
// wait for a running sync (which holds it exclusively) to finish. consistent
// is false only when a sync was still running at the deadline. A missing or
// unreadable lock file means there is nothing to wait for, since status must
// still report something; the lock file is never created here, so an
// unprivileged status run never writes to the state directory.
func sharedSyncLock(ctx context.Context, path string, wait time.Duration) (release func(), consistent bool) {
	noop := func() {}
	if path == "" {
		return noop, true
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return noop, true
	}
	deadline := time.Now().Add(wait)
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB)
		if err == nil {
			return func() {
				_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
				f.Close()
			}, true
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) || !time.Now().Before(deadline) {
			f.Close()
			return noop, !errors.Is(err, syscall.EWOULDBLOCK)
		}
		select {
		case <-ctx.Done():
			f.Close()
			return noop, false
		case <-time.After(100 * time.Millisecond):
		}
	}
}
