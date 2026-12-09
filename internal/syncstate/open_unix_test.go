//go:build unix

package syncstate

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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

// The service account can replace the state file with a huge sparse file;
// reading it must be refused rather than exhaust memory.
func TestLoadRejectsOversizedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "status.json")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(MaxSize + 1); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err := Load(path); !errors.Is(err, ErrTooLarge) {
		t.Errorf("Load(oversized) = %v, want ErrTooLarge", err)
	}
}

func TestSaveRefusesWhatLoadWouldReject(t *testing.T) {
	st := &State{Users: map[string]*User{}}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	long := strings.Repeat("x", 512)
	for i := 0; i < 20000; i++ {
		st.Record(fmt.Sprintf("user%d", i), now, ResultError, 0, errors.New(long))
	}
	path := filepath.Join(t.TempDir(), "status.json")
	if err := Save(path, st, -1, -1); !errors.Is(err, ErrTooLarge) {
		t.Errorf("Save(oversized) = %v, want ErrTooLarge", err)
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("Save wrote an oversized state file")
	}
}
