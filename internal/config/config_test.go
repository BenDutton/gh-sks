package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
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
	want := []Mapping{{LinuxUser: "alice", GitHubUser: "octocat"}, {LinuxUser: "bob", GitHubUser: "defunkt"}}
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
	if res, err := Add(path, m); err != nil || res != Added {
		t.Fatalf("Add = %v, %v", res, err)
	}
	dup, _ := NewMapping("alice", "OCTOCAT")
	if res, err := Add(path, dup); err != nil || res != Unchanged {
		t.Fatalf("Add duplicate = %v, %v", res, err)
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

func TestParseExpiry(t *testing.T) {
	want := time.Date(2025, 6, 30, 15, 0, 0, 0, time.UTC)
	for _, in := range []string{"2025-06-30T15:00:00Z", "2025-06-30T17:00:00+02:00", "2025-06-30T10:00:00-05:00", "2025-07-01T14:59:00+23:59"} {
		got, err := ParseExpiry(in)
		if err != nil || !got.Equal(want) || got.Location() != time.UTC {
			t.Errorf("ParseExpiry(%q) = %v, %v; want %v UTC", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "2025-06-30", "2025-06-30T15:00:00", "2025-06-30 15:00:00Z", "2025-06-30T15:00:00.5Z", "1719759600", "tomorrow", "0001-01-01T00:00:00Z", "0001-01-01T01:00:00+01:00",
		"2027-01-01T00:00:00+02:60", "2027-01-01T00:00:00+24:00", "2027-01-01T00:00:00.000Z",
		"2027-01-01T00:00:00.0000000001Z", "2027-01-01T00:00:00+0200", "2027-01-01T00:00:60Z",
		"2027-02-30T00:00:00Z", "2027-01-01T24:00:00Z", " 2027-01-01T00:00:00Z"} {
		if _, err := ParseExpiry(bad); err == nil {
			t.Errorf("ParseExpiry(%q) succeeded, want error", bad)
		}
	}
}

func TestParseExpiringMappings(t *testing.T) {
	in := "alice octocat expires=2025-06-30T17:00:00+02:00\n" +
		"bob defunkt\n" +
		"carol ghost expires=never\n" +
		"dave ghost until=2025-06-30T15:00:00Z\n" +
		"erin ghost expires=2025-06-30T15:00:00Z extra\n"
	f, err := Parse(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Mappings) != 2 || len(f.Malformed) != 3 {
		t.Fatalf("mappings = %v, malformed = %q", f.Mappings, f.Malformed)
	}
	exp := time.Date(2025, 6, 30, 15, 0, 0, 0, time.UTC)
	if a := f.Mappings[0]; !a.Expires.Equal(exp) || a.String() != "alice octocat expires=2025-06-30T15:00:00Z" {
		t.Errorf("alice = %+v (%s)", a, a)
	}
	if b := f.Mappings[1]; !b.Expires.IsZero() || b.String() != "bob defunkt" {
		t.Errorf("bob = %+v (%s)", b, b)
	}
}

func TestMappingExpiredBoundary(t *testing.T) {
	exp := time.Date(2025, 6, 30, 15, 0, 0, 0, time.UTC)
	m := Mapping{LinuxUser: "alice", GitHubUser: "octocat", Expires: exp}
	if m.Expired(exp.Add(-time.Nanosecond)) {
		t.Error("expired just before expiration")
	}
	if !m.Expired(exp) {
		t.Error("not expired at expiration instant")
	}
	if !m.Expired(exp.Add(time.Second)) {
		t.Error("not expired after expiration")
	}
	if (Mapping{LinuxUser: "alice", GitHubUser: "octocat"}).Expired(time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Error("non-expiring mapping reported expired")
	}
}

func TestAddUpdatesExpiration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users")
	if err := os.WriteFile(path, []byte("# keep\nalice octocat\nbob defunkt expires=2025-01-01T00:00:00Z\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	exp := time.Date(2025, 6, 30, 15, 0, 0, 0, time.UTC)

	m := Mapping{LinuxUser: "alice", GitHubUser: "octocat", Expires: exp}
	if res, err := Add(path, m); err != nil || res != Updated {
		t.Fatalf("Add with expiry = %v, %v; want Updated", res, err)
	}
	if res, err := Add(path, m); err != nil || res != Unchanged {
		t.Fatalf("Add same expiry = %v, %v; want Unchanged", res, err)
	}
	// Re-adding without an expiration makes the grant permanent again.
	if res, err := Add(path, Mapping{LinuxUser: "bob", GitHubUser: "defunkt"}); err != nil || res != Updated {
		t.Fatalf("Add clearing expiry = %v, %v; want Updated", res, err)
	}
	if res, err := Add(path, Mapping{LinuxUser: "carol", GitHubUser: "ghost", Expires: exp}); err != nil || res != Added {
		t.Fatalf("Add new expiring = %v, %v; want Added", res, err)
	}
	data, _ := os.ReadFile(path)
	want := "# keep\nalice octocat expires=2025-06-30T15:00:00Z\nbob defunkt\ncarol ghost expires=2025-06-30T15:00:00Z\n"
	if string(data) != want {
		t.Errorf("file = %q, want %q", data, want)
	}

	// Remove matches the pair whatever its expiration.
	if removed, err := Remove(path, Mapping{LinuxUser: "carol", GitHubUser: "ghost"}); err != nil || !removed {
		t.Fatalf("Remove = %v, %v", removed, err)
	}
}

func TestParseKeepsLineNumbers(t *testing.T) {
	in := "# c\nalice octocat\n\ncarol\nbob defunkt expires=2030-01-01T00:00:00Z\ndave ghost expires=x expires=y\nerin ghost color=red\n"
	f, err := Parse(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := f.Lines, []int{2, 5}; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("Lines = %v, want %v", got, want)
	}
	want := []struct {
		line int
		text string
		err  string
	}{
		{4, "carol", "got 1 field"},
		{6, "dave ghost expires=x expires=y", "invalid expiration"},
		{7, "erin ghost color=red", `unknown field "color"`},
	}
	if len(f.Malformed) != len(want) {
		t.Fatalf("Malformed = %v", f.Malformed)
	}
	for i, w := range want {
		got := f.Malformed[i]
		if got.Line != w.line || got.Text != w.text || !strings.Contains(got.Err.Error(), w.err) {
			t.Errorf("Malformed[%d] = %d %q %v; want %d %q ...%s...", i, got.Line, got.Text, got.Err, w.line, w.text, w.err)
		}
	}
	f, _ = Parse(strings.NewReader("a b expires=2030-01-01T00:00:00Z expires=2030-01-01T00:00:00Z\n"))
	if len(f.Malformed) != 1 || !strings.Contains(f.Malformed[0].Err.Error(), `duplicate field "expires"`) {
		t.Errorf("duplicate expires: %v", f.Malformed)
	}
}
