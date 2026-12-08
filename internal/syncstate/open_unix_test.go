//go:build unix

package syncstate

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestLoadRejectsFIFOAndSymlink(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo.json")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := Load(fifo)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("Load(FIFO) = nil error, want rejection")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Load blocked on a FIFO")
	}

	real := filepath.Join(dir, "real.json")
	if err := os.WriteFile(real, []byte(`{"version":1}`), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(link); err == nil {
		t.Error("Load(symlink) = nil error, want rejection")
	}
}
