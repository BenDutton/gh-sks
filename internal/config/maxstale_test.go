package config

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestParseMaxStale(t *testing.T) {
	const day = 24 * time.Hour
	for in, want := range map[string]MaxStale{
		"off":   MaxStaleOff,
		"7d":    MaxStale(7 * day),
		"72h":   MaxStale(72 * time.Hour),
		"1d12h": MaxStale(36 * time.Hour),
		"90m":   MaxStale(90 * time.Minute),
		"1h30m": MaxStale(90 * time.Minute),
		"1.5h":  MaxStale(90 * time.Minute),
		"1m":    MaxStale(time.Minute),
		"1m30s": MaxStale(90 * time.Second),
	} {
		if got, err := ParseMaxStale(in); err != nil || got != want {
			t.Errorf("ParseMaxStale(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{
		"", "0", "0d", "0h", "-1h", "+1h", "7", "7 d", "1w", "OFF", "never",
		"1.5d", "1d-1h", "500ms", "1.5s", "d", "h", "99999999d", "9999999999h",
		"1s", "30s", "59s", "0m59s", // under the 1m minimum
	} {
		if got, err := ParseMaxStale(in); err == nil {
			t.Errorf("ParseMaxStale(%q) = %v, want error", in, got)
		}
	}
}

func TestMaxStaleString(t *testing.T) {
	for in, want := range map[string]string{
		"off": "off", "7d": "7d", "168h": "7d", "72h": "3d", "36h": "36h",
		"1d12h": "36h", "90m": "1h30m", "1h": "1h", "30m": "30m", "1h0m5s": "1h0m5s",
		"1m": "1m", "1m30s": "1m30s", "2m45s": "2m45s", "1h2m30s": "1h2m30s",
		"1h0m10s": "1h0m10s", "1d0h0m20s": "24h0m20s", "10m": "10m", "1h10m": "1h10m",
	} {
		d, err := ParseMaxStale(in)
		if err != nil {
			t.Fatal(err)
		}
		if got := d.String(); got != want {
			t.Errorf("%q.String() = %q, want %q", in, got, want)
		}
		if back, err := ParseMaxStale(d.String()); err != nil || back != d {
			t.Errorf("round trip %q = %v, %v", in, back, err)
		}
	}
	if s := MaxStale(0).String(); s != "" {
		t.Errorf("unset String = %q", s)
	}
}

func TestMaxStaleStale(t *testing.T) {
	synced := time.Date(2025, 6, 30, 12, 0, 0, 0, time.UTC)
	d := MaxStale(time.Hour)
	if d.Stale(synced, synced.Add(time.Hour-time.Nanosecond)) {
		t.Error("stale before cutoff")
	}
	if !d.Stale(synced, synced.Add(time.Hour)) {
		t.Error("not stale at cutoff")
	}
	if d.Stale(time.Time{}, synced.Add(1000*time.Hour)) {
		t.Error("line without sync time reported stale")
	}
	if MaxStaleOff.Stale(synced, synced.Add(1000*time.Hour)) {
		t.Error("off reported stale")
	}
}

func TestParseMappingMaxStale(t *testing.T) {
	in := "alice octocat max_stale=24h\n" +
		"bob defunkt max_stale=off expires=2025-06-30T15:00:00Z\n" +
		"carol ghost expires=2025-06-30T15:00:00Z max_stale=2d\n" +
		"dave ghost max_stale=soon\n" +
		"erin ghost max_stale=1h max_stale=2h\n" +
		"frank ghost max_stale=\n"
	f, err := Parse(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Mappings) != 3 || len(f.Malformed) != 3 {
		t.Fatalf("mappings = %v, malformed = %q", f.Mappings, f.Malformed)
	}
	for i, want := range []string{
		"alice octocat max_stale=1d",
		"bob defunkt expires=2025-06-30T15:00:00Z max_stale=off",
		"carol ghost expires=2025-06-30T15:00:00Z max_stale=2d",
	} {
		if got := f.Mappings[i].String(); got != want {
			t.Errorf("mapping %d = %q, want %q", i, got, want)
		}
	}
}

func TestParseSettings(t *testing.T) {
	s, warn, err := ParseSettings(strings.NewReader("# comment\n\n  max_stale = 72h  \n"))
	if err != nil || len(warn) != 0 || s.MaxStale != MaxStale(72*time.Hour) {
		t.Errorf("ParseSettings = %+v, %q, %v", s, warn, err)
	}
	s, warn, _ = ParseSettings(strings.NewReader("max_stale=off\n"))
	if s.MaxStale != MaxStaleOff || len(warn) != 0 {
		t.Errorf("off = %+v, %q", s, warn)
	}
	// An invalid value falls back to the built-in default rather than an
	// earlier line or "off".
	s, warn, _ = ParseSettings(strings.NewReader("max_stale = 1h\nmax_stale = soon\ncolour = blue\njunk\n"))
	if s.MaxStale.Set() || len(warn) != 3 {
		t.Errorf("invalid = %+v, %q", s, warn)
	}

	dir := t.TempDir()
	if s, _, err := LoadSettings(filepath.Join(dir, "missing")); err != nil || s.MaxStale.Set() {
		t.Errorf("LoadSettings(missing) = %+v, %v", s, err)
	}
	if s, _, err := LoadSettings(""); err != nil || s.MaxStale.Set() {
		t.Errorf("LoadSettings(\"\") = %+v, %v", s, err)
	}
	path := filepath.Join(dir, "gh-sks.conf")
	if err := os.WriteFile(path, []byte("max_stale = 3d\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if s, _, err := LoadSettings(path); err != nil || s.MaxStale != MaxStale(72*time.Hour) {
		t.Errorf("LoadSettings = %+v, %v", s, err)
	}
}

func TestMaxStaleFor(t *testing.T) {
	f, err := Parse(strings.NewReader("root alice max_stale=24h\n" +
		"root bob\n" +
		"deploy ci-bot max_stale=off\n" +
		"web carol max_stale=1h\n" +
		"web carol max_stale=3h\n" +
		"web carol\n" +
		"db dave max_stale=1h\n" +
		"db dave max_stale=off\n"))
	if err != nil {
		t.Fatal(err)
	}
	day := MaxStale(24 * time.Hour)
	for _, tc := range []struct {
		name          string
		global        MaxStale
		linux, github string
		want          MaxStale
	}{
		{"built-in default", 0, "root", "bob", DefaultMaxStale},
		{"global overrides default", MaxStale(72 * time.Hour), "root", "bob", MaxStale(72 * time.Hour)},
		{"global off", MaxStaleOff, "root", "bob", MaxStaleOff},
		{"mapping overrides default", 0, "root", "alice", day},
		{"mapping overrides global", MaxStale(72 * time.Hour), "root", "alice", day},
		{"mapping overrides global off", MaxStaleOff, "root", "alice", day},
		{"mapping off", MaxStale(time.Hour), "deploy", "ci-bot", MaxStaleOff},
		{"github user is case-insensitive", 0, "deploy", "CI-Bot", MaxStaleOff},
		{"duplicates: inherited global is loosest", MaxStale(72 * time.Hour), "web", "carol", MaxStale(72 * time.Hour)},
		{"duplicates: largest explicit wins", MaxStale(time.Minute), "web", "carol", MaxStale(3 * time.Hour)},
		{"duplicates: off wins", 0, "db", "dave", MaxStaleOff},
		{"unmapped pair uses global", MaxStale(2 * time.Hour), "root", "nobody", MaxStale(2 * time.Hour)},
		{"unmapped pair uses default", 0, "nobody", "alice", DefaultMaxStale},
	} {
		if got := f.Pairs().MaxStaleFor(tc.linux, tc.github, Settings{MaxStale: tc.global}, time.Time{}); got != tc.want {
			t.Errorf("%s: MaxStaleFor(%s, %s) = %v, want %v", tc.name, tc.linux, tc.github, got, tc.want)
		}
	}
}

func TestAddUpdatesMaxStale(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users")
	if err := os.WriteFile(path, []byte("alice octocat\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m := Mapping{LinuxUser: "alice", GitHubUser: "octocat", MaxStale: MaxStale(24 * time.Hour)}
	if res, err := Add(path, m); err != nil || res != Updated {
		t.Fatalf("Add with max_stale = %v, %v; want Updated", res, err)
	}
	if res, err := Add(path, m); err != nil || res != Unchanged {
		t.Fatalf("Add same max_stale = %v, %v; want Unchanged", res, err)
	}
	if res, err := Add(path, Mapping{LinuxUser: "bob", GitHubUser: "defunkt", MaxStale: MaxStaleOff}); err != nil || res != Added {
		t.Fatalf("Add new = %v, %v; want Added", res, err)
	}
	data, _ := os.ReadFile(path)
	if want := "alice octocat max_stale=1d\nbob defunkt max_stale=off\n"; string(data) != want {
		t.Errorf("file = %q, want %q", data, want)
	}
	// Re-adding without max_stale returns the pair to the inherited value.
	if res, err := Add(path, Mapping{LinuxUser: "alice", GitHubUser: "octocat"}); err != nil || res != Updated {
		t.Fatalf("Add clearing max_stale = %v, %v; want Updated", res, err)
	}
}

// An expired duplicate grants nothing, so it must not loosen a live limit.
func TestMaxStaleForIgnoresExpiredDuplicates(t *testing.T) {
	f, err := Parse(strings.NewReader("alice octocat max_stale=1h\n" +
		"alice octocat max_stale=off expires=2025-06-30T15:00:00Z\n" +
		"bob defunkt max_stale=off expires=2025-06-30T15:00:00Z\n"))
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Date(2025, 6, 30, 15, 0, 0, 0, time.UTC)
	if got := f.Pairs().MaxStaleFor("alice", "octocat", Settings{}, exp.Add(-time.Second)); got != MaxStaleOff {
		t.Errorf("before expiry = %v, want off", got)
	}
	if got := f.Pairs().MaxStaleFor("alice", "octocat", Settings{}, exp); got != MaxStale(time.Hour) {
		t.Errorf("at expiry = %v, want 1h", got)
	}
	// With only an expired line left, the pair falls back to the global value.
	if got := f.Pairs().MaxStaleFor("bob", "defunkt", Settings{MaxStale: MaxStale(2 * time.Hour)}, exp); got != MaxStale(2*time.Hour) {
		t.Errorf("only expired line = %v, want global 2h", got)
	}
}

func TestPairsGrants(t *testing.T) {
	f, err := Parse(strings.NewReader("alice OctoCat\n" +
		"bob defunkt expires=2025-06-30T15:00:00Z\n" +
		"bob defunkt expires=2025-07-01T00:00:00Z\n" +
		"carol ghost expires=2025-06-30T15:00:00Z\n"))
	if err != nil {
		t.Fatal(err)
	}
	p := f.Pairs()
	now := time.Date(2025, 6, 30, 15, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		linux, github string
		want          bool
	}{
		{"alice", "octocat", true},
		{"alice", "OCTOCAT", true},  // GitHub names are case-insensitive
		{"Alice", "octocat", false}, // Linux names are not
		{"bob", "defunkt", true},    // one duplicate is still live
		{"carol", "ghost", false},   // only line expired
		{"dave", "octocat", false},  // never mapped
	} {
		if got := p.Grants(tc.linux, tc.github, now); got != tc.want {
			t.Errorf("Grants(%s, %s) = %v, want %v", tc.linux, tc.github, got, tc.want)
		}
	}
}

// A FIFO at the settings or mapping path is rejected at once instead of
// blocking until a writer connects.
func TestLoadRejectsFIFO(t *testing.T) {
	p := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(p, 0o644); err != nil {
		t.Skip("mkfifo:", err)
	}
	done := make(chan error, 2)
	go func() { _, _, err := LoadSettings(p); done <- err }()
	go func() { _, err := Load(p); done <- err }()
	for range 2 {
		select {
		case err := <-done:
			if err == nil {
				t.Error("loading a FIFO succeeded, want an error")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("loading a FIFO blocked")
		}
	}
}

// ServedUntil agrees with Policy on whether keys are served, and says when
// they stopped from every line, expired ones included.
func TestServedUntil(t *testing.T) {
	synced := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	at := func(h int) time.Time { return synced.Add(time.Duration(h) * time.Hour) }
	for _, tc := range []struct {
		config string
		now    time.Time
		served bool
		until  time.Time
	}{
		{"alice octocat max_stale=1h\n", at(3), false, at(1)},
		{"alice octocat\n", at(3), true, time.Time{}},
		// An expiring line with max_stale off outlasts a permanent 1h line.
		{"alice octocat max_stale=off expires=2026-12-01T12:00:00Z\nalice octocat max_stale=1h\n", at(3), false, at(2)},
		{"alice octocat max_stale=off expires=2026-12-01T12:00:00Z\nalice octocat max_stale=1h\n", at(1), true, time.Time{}},
		{"alice octocat max_stale=1h\nalice octocat max_stale=off expires=2026-12-01T12:00:00Z\n", at(3), false, at(2)},
		// The earlier of expiration and cutoff ends a line.
		{"alice octocat max_stale=1h expires=2026-12-01T13:00:00Z\n", at(3), false, at(1)},
		{"# removed\n", at(3), false, time.Time{}},
	} {
		f, err := Parse(strings.NewReader(tc.config))
		if err != nil {
			t.Fatal(err)
		}
		pairs := f.Pairs()
		served, until := pairs.ServedUntil("alice", "octocat", synced, Settings{}, tc.now)
		if served != tc.served || !until.Equal(tc.until) {
			t.Errorf("%q at %v: ServedUntil = %v, %v; want %v, %v", tc.config, tc.now, served, until, tc.served, tc.until)
		}
		limit, granted := pairs.Policy("alice", Settings{}, tc.now)("octocat")
		if policyServes := granted && !limit.Stale(synced, tc.now); policyServes != served {
			t.Errorf("%q at %v: Policy serves = %v, ServedUntil = %v", tc.config, tc.now, policyServes, served)
		}
	}
}
