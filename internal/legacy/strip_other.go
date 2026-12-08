//go:build unix && !linux

package legacy

import (
	"os"
	"syscall"

	"github.com/BenDutton/gh-sks/internal/atomicfile"
)

func stripFile(path string) (bool, error) {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return false, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return false, nil
	}
	data, err := readBounded(f)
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
	if err := atomicfile.Write(path, []byte(Strip(string(data))), fi.Mode().Perm(), uid, gid, (*os.File).Chown); err != nil {
		return false, err
	}
	return true, nil
}
