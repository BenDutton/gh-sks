package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestParse(t *testing.T) {
	in := `# comment
alice OctoCat

  bob   defunkt  
carol
dave bad/name
erin a b
`
	f, err := Parse(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	want := []Mapping{{"alice", "octocat"}, {"bob", "defunkt"}}
	if len(f.Mappings) != len(want) {
		t.Fatalf("mappings = %v, want %v", f.Mappings, want)
	}
	for i := range want {
		if f.Mappings[i] != want[i] {
			t.Errorf("mapping %d = %v, want %v", i, f.Mappings[i], want[i])
		}
	}
	if len(f.Malformed) != 3 {
		t.Errorf("malformed = %q, want 3 lines", f.Malformed)
	}
}

func TestNewMappingRejectsUnsafeLinuxUsers(t *testing.T) {
	for _, bad := range []string{"", ".", "..", ".hidden", "a/b", "a:b", "a b", "a\tb", "unused\nroot", "a\rb", "a\vb", "a\fb", "a\u00a0b", "a\x00b"} {
		if _, err := NewMapping(bad, "octocat"); err == nil {
			t.Errorf("NewMapping(%q, octocat) succeeded, want error", bad)
		}
	}
}

func TestAddAndRemove(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "users")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	// No trailing newline: Add must not join onto the last line.
	if err := os.WriteFile(path, []byte("# keep me\nalice octocat"), 0o640); err != nil {
		t.Fatal(err)
	}

	m, _ := NewMapping("bob", "Defunkt")
	if added, err := Add(path, m); err != nil || !added {
		t.Fatalf("Add = %v, %v", added, err)
	}
	dup, _ := NewMapping("alice", "OCTOCAT")
	if added, err := Add(path, dup); err != nil || added {
		t.Fatalf("Add duplicate = %v, %v", added, err)
	}

	if removed, err := Remove(path, dup); err != nil || !removed {
		t.Fatalf("Remove = %v, %v", removed, err)
	}
	if removed, err := Remove(path, dup); err != nil || removed {
		t.Fatalf("Remove missing = %v, %v", removed, err)
	}

	data, _ := os.ReadFile(path)
	if got, want := string(data), "# keep me\nbob defunkt\n"; got != want {
		t.Errorf("file = %q, want %q", got, want)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o640 {
		t.Errorf("mode = %v, want 0640", fi.Mode().Perm())
	}
}

func TestAddConcurrent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users")
	const n = 16
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			m, err := NewMapping(fmt.Sprintf("user%d", i), fmt.Sprintf("ghuser%d", i))
			if err != nil {
				errs <- err
				return
			}
			if _, err := Add(path, m); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	f, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Mappings) != n {
		t.Errorf("got %d mappings, want %d (concurrent update lost)", len(f.Mappings), n)
	}
}
