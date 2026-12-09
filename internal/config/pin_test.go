package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseID(t *testing.T) {
	in := "alice octocat id=583231\n" +
		"bob defunkt expires=2025-06-30T17:00:00Z id=2\n" +
		"carol x id=1 expires=2025-06-30T17:00:00Z\n" +
		"bad1 x id=0\n" +
		"bad2 x id=-1\n" +
		"bad3 x id=01\n" +
		"bad4 x id=+1\n" +
		"bad5 x id=abc\n" +
		"bad6 x id=1 id=1\n" +
		"bad7 x id=99999999999999999999\n" +
		"bad8 x id=1 expires=2025-06-30T17:00:00Z extra\n" +
		"bad9 x id=\n"
	f, err := Parse(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Date(2025, 6, 30, 17, 0, 0, 0, time.UTC)
	want := []Mapping{
		{LinuxUser: "alice", GitHubUser: "octocat", ID: 583231},
		{LinuxUser: "bob", GitHubUser: "defunkt", ID: 2, Expires: exp},
		{LinuxUser: "carol", GitHubUser: "x", ID: 1, Expires: exp},
	}
	if len(f.Mappings) != len(want) {
		t.Fatalf("mappings = %v, want %v", f.Mappings, want)
	}
	for i := range want {
		if f.Mappings[i] != want[i] {
			t.Errorf("mapping %d = %+v, want %+v", i, f.Mappings[i], want[i])
		}
	}
	if len(f.Malformed) != 9 {
		t.Errorf("malformed = %q, want 9 lines", f.Malformed)
	}
	if got := want[1].String(); got != "bob defunkt id=2 expires=2025-06-30T17:00:00Z" {
		t.Errorf("String = %q", got)
	}
}

func TestAddRepins(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users")
	if err := os.WriteFile(path, []byte("alice octocat\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m := Mapping{LinuxUser: "alice", GitHubUser: "octocat", ID: 1}
	if res, err := Add(path, m); err != nil || res != Updated {
		t.Fatalf("Add pin = %v, %v", res, err)
	}
	if res, err := Add(path, m); err != nil || res != Unchanged {
		t.Fatalf("Add same = %v, %v", res, err)
	}
	m.ID = 2
	var pce *PinChangedError
	if _, err := Add(path, m); !errors.As(err, &pce) || pce.PinnedID != 1 {
		t.Fatalf("Add to a new account = %v, want PinChangedError", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "alice octocat id=1\n" {
		t.Fatalf("file after refused Add = %q", b)
	}
	if res, err := Repin(path, m); err != nil || res != Updated {
		t.Fatalf("Repin = %v, %v", res, err)
	}
	if b, _ := os.ReadFile(path); string(b) != "alice octocat id=2\n" {
		t.Errorf("file = %q", b)
	}
}

func TestPin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users")
	in := "# comment\n" +
		"alice octocat\n" +
		"bob octocat expires=2025-06-30T17:00:00Z\n" +
		"carol defunkt id=7\n" +
		"dave ghost\n" +
		"broken line here x y\n"
	if err := os.WriteFile(path, []byte(in), 0o640); err != nil {
		t.Fatal(err)
	}
	ids := map[string]int64{"octocat": 583231, "defunkt": 99}
	got, conflicts, err := Pin(path, func(m Mapping) int64 { return ids[m.GitHubUser] })
	if err != nil || len(got) != 2 || len(conflicts) != 0 || got[0].ID != 583231 {
		t.Fatalf("Pin = %+v, %v, %v", got, conflicts, err)
	}
	want := "# comment\n" +
		"alice octocat id=583231\n" +
		"bob octocat id=583231 expires=2025-06-30T17:00:00Z\n" +
		"carol defunkt id=7\n" + // already pinned: left alone
		"dave ghost\n" +
		"broken line here x y\n"
	b, _ := os.ReadFile(path)
	if string(b) != want {
		t.Errorf("file =\n%s\nwant\n%s", b, want)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o640 {
		t.Errorf("mode = %v, want preserved 0640", fi.Mode().Perm())
	}
	if got, _, err := Pin(path, func(Mapping) int64 { return 0 }); err != nil || len(got) != 0 {
		t.Errorf("Pin nothing = %v, %v", got, err)
	}
}

func TestAddCommandQuotes(t *testing.T) {
	exp := time.Date(2025, 6, 30, 17, 0, 0, 0, time.UTC)
	if got, want := AddCommand("deploy", "octocat", exp, "", true), "sudo gh-sks add --repin deploy octocat --expires 2025-06-30T17:00:00Z"; got != want {
		t.Errorf("AddCommand = %q, want %q", got, want)
	}
	if got, want := AddCommand(`DOMAIN\o'brien`, "octocat", time.Time{}, "", false), `sudo gh-sks add 'DOMAIN\o'\''brien' octocat`; got != want {
		t.Errorf("AddCommand = %q, want %q", got, want)
	}
	if got, want := AddCommand("deploy", "octocat", time.Time{}, "10.8.0.0/16,203.0.113.7", true), "sudo gh-sks add --repin deploy octocat --from '10.8.0.0/16,203.0.113.7'"; got != want {
		t.Errorf("AddCommand = %q, want %q", got, want)
	}
}

func TestPairGrant(t *testing.T) {
	exp := time.Date(2025, 6, 30, 17, 0, 0, 0, time.UTC)
	m := Mapping{LinuxUser: "deploy", GitHubUser: "octocat"}
	same := []Mapping{
		{LinuxUser: "deploy", GitHubUser: "octocat", Expires: exp, From: "10.0.0.0/8"},
		{LinuxUser: "deploy", GitHubUser: "OctoCat", From: "10.0.0.0/8"},
		{LinuxUser: "other", GitHubUser: "octocat"},
	}
	if e, f, ok := PairGrant(same, m); !ok || !e.IsZero() || f != "10.0.0.0/8" {
		t.Errorf("PairGrant = %v, %q, %v; want zero, 10.0.0.0/8, true", e, f, ok)
	}
	differ := append(same, Mapping{LinuxUser: "deploy", GitHubUser: "octocat"})
	if _, _, ok := PairGrant(differ, m); ok {
		t.Error("PairGrant ok with different restrictions")
	}
}

func TestPinKeepsExistingPinOfDuplicates(t *testing.T) {
	// An expiring pinned line and a permanent unpinned duplicate. The name
	// has since changed hands: the duplicate must not be pinned to the new
	// account, or it would grant permanent access once the pin expires.
	path := filepath.Join(t.TempDir(), "users")
	in := "alice octocat id=1 expires=2999-01-01T00:00:00Z\nalice octocat\n"
	if err := os.WriteFile(path, []byte(in), 0o644); err != nil {
		t.Fatal(err)
	}
	got, conflicts, err := Pin(path, func(Mapping) int64 { return 2 })
	if err != nil || len(got) != 0 || len(conflicts) != 1 || conflicts[0].PinnedID != 1 || conflicts[0].Mapping.ID != 2 {
		t.Errorf("Pin to a new account = %v, %v, %v; want one conflict", got, conflicts, err)
	}
	if got, conflicts, err := Pin(path, func(Mapping) int64 { return 1 }); err != nil || len(got) != 1 || len(conflicts) != 0 {
		t.Errorf("Pin to the same account = %v, %v, %v; want 1 pinned", got, conflicts, err)
	}
	if b, _ := os.ReadFile(path); string(b) != "alice octocat id=1 expires=2999-01-01T00:00:00Z\nalice octocat id=1\n" {
		t.Errorf("file = %q", b)
	}
}

func TestPinRejectsDuplicateIfAnyPinDiffers(t *testing.T) {
	// Expiring pins to accounts 1 and 2 plus a permanent unpinned line.
	// Pinning that line to 2 would let account 2 outlive the pin to 1.
	path := filepath.Join(t.TempDir(), "users")
	in := "alice octocat id=1 expires=2999-01-01T00:00:00Z\nalice octocat id=2 expires=2999-01-01T00:00:00Z\nalice octocat\n"
	if err := os.WriteFile(path, []byte(in), 0o644); err != nil {
		t.Fatal(err)
	}
	got, conflicts, err := Pin(path, func(Mapping) int64 { return 2 })
	if err != nil || len(got) != 0 || len(conflicts) != 1 || conflicts[0].PinnedID != 1 {
		t.Errorf("Pin = %v, %v, %v; want one conflict naming pin 1", got, conflicts, err)
	}
	if b, _ := os.ReadFile(path); string(b) != in {
		t.Errorf("file = %q, want unchanged", b)
	}
}

func TestEffectiveExpiry(t *testing.T) {
	t1 := time.Date(2025, 6, 30, 0, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Hour)
	a := Mapping{LinuxUser: "alice", GitHubUser: "octocat"}
	ms := []Mapping{
		{LinuxUser: "alice", GitHubUser: "octocat", Expires: t1},
		{LinuxUser: "alice", GitHubUser: "octocat", Expires: t2},
		{LinuxUser: "bob", GitHubUser: "octocat"},
	}
	if got := EffectiveExpiry(ms, a); !got.Equal(t2) {
		t.Errorf("latest = %v, want %v", got, t2)
	}
	ms = append(ms, Mapping{LinuxUser: "alice", GitHubUser: "octocat"})
	if got := EffectiveExpiry(ms, a); !got.IsZero() {
		t.Errorf("with a permanent line = %v, want zero", got)
	}
}
