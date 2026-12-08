package atomicfile

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestWrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "target")

	var gotUID, gotGID int
	var gotFile *os.File
	chown := func(f *os.File, uid, gid int) error {
		gotFile = f
		gotUID, gotGID = uid, gid
		return nil
	}
	if err := Write(path, []byte("hello"), 0o640, 100, 200, chown); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); string(got) != "hello" {
		t.Errorf("content = %q, want hello", got)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o640 {
		t.Errorf("mode = %v, want 0640", fi.Mode().Perm())
	}
	if gotFile == nil {
		t.Error("chown received nil *os.File")
	}
	if gotUID != 100 || gotGID != 200 {
		t.Errorf("chown got (%d, %d), want (100, 200)", gotUID, gotGID)
	}

	failChown := func(*os.File, int, int) error { return errors.New("boom") }
	if err := Write(path, []byte("bad"), 0o600, 1, 1, failChown); err == nil {
		t.Fatal("expected error from failing chown")
	}
	if got, _ := os.ReadFile(path); string(got) != "hello" {
		t.Errorf("target modified on failure: %q", got)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Errorf("temp file left behind: %d entries", len(entries))
	}
}
