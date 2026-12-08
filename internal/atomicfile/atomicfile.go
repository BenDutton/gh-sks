// Package atomicfile writes files atomically via a temp file and rename.
package atomicfile

import (
	"os"
	"path/filepath"
)

// ChownFunc changes file ownership through an open file descriptor.
// (*os.File).Chown matches this signature so tests can stub it.
type ChownFunc func(f *os.File, uid, gid int) error

// Write atomically replaces path with data. The temp file is created in the
// same directory so the final rename stays on one filesystem. If chown is
// non-nil and uid/gid are >= 0, ownership is applied to the open temp file
// before closing and renaming.
func Write(path string, data []byte, perm os.FileMode, uid, gid int, chown ChownFunc) (err error) {
	dir, base := filepath.Split(path)
	if dir == "" {
		dir = "."
	}
	tmp, err := os.CreateTemp(dir, "."+base+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()

	if _, err = tmp.Write(data); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Chmod(perm); err != nil {
		return err
	}
	if chown != nil && uid >= 0 && gid >= 0 {
		if err = chown(tmp, uid, gid); err != nil {
			return err
		}
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}
