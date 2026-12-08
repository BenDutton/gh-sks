package syncstate

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadMissingAndCorrupt(t *testing.T) {
	dir := t.TempDir()
	st, err := Load(filepath.Join(dir, "missing.json"))
	if !errors.Is(err, fs.ErrNotExist) || st == nil || st.Users == nil {
		t.Fatalf("Load(missing) = %+v, %v; want empty state and ErrNotExist", st, err)
	}
	if _, err := LoadForUpdate(filepath.Join(dir, "missing.json")); err != nil {
		t.Errorf("LoadForUpdate(missing) = %v, want nil", err)
	}

	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	if st, err := Load(bad); err == nil || st == nil || st.Users == nil {
		t.Errorf("Load(corrupt) = %+v, %v; want empty state and error", st, err)
	}
}

func TestRecordAndRoundTrip(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	t1 := t0.Add(15 * time.Minute)
	st := &State{Users: map[string]*User{}}
	st.Record("octocat", t0, ResultOK, 2, nil)
	st.Record("octocat", t1, ResultError, 0, errors.New("timeout"))
	st.Record("gone", t1, ResultOK, 1, nil)
	st.Retain(map[string]bool{"octocat": true})

	path := filepath.Join(t.TempDir(), "status.json")
	if err := Save(path, st, -1, -1); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	u := got.Users["octocat"]
	if u == nil || u.Result != ResultError || !u.LastAttempt.Equal(t1) || u.LastSuccess == nil || !u.LastSuccess.Equal(t0) || u.Error != "timeout" {
		t.Errorf("octocat = %+v; want error at %v keeping last success %v", u, t1, t0)
	}
	if _, ok := got.Users["gone"]; ok {
		t.Error("Retain kept an unlisted user")
	}
}
