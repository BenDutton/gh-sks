package attribution

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/BenDutton/gh-sks/internal/config"
	"github.com/BenDutton/gh-sks/internal/keycache"
)

// GitHub's published ed25519 host key and fingerprint.
const (
	keyA = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
	fpA  = "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"
	keyB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMTaIf3m6OsSAxJqb3Exg/6zLci6OdqZnt2KTsd4Qd/E"
	fpB  = "SHA256:zQSJxsyEhrjo2UYA+n0VhUcmRDdpWLZB4S/ROTxMB78"
)

func TestFingerprint(t *testing.T) {
	for _, line := range []string{
		keyA,
		keyA + " github:octocat",
		keyA + " github:octocat expires=2030-01-01T00:00:00Z",
		`from="10.0.0.0/8",no-pty ` + keyA + " comment",
	} {
		if got, err := Fingerprint(line); err != nil || got != fpA {
			t.Errorf("Fingerprint(%q) = %q, %v; want %q", line, got, err, fpA)
		}
	}
	for _, bad := range []string{"", "ssh-ed25519", "ssh-ed25519 !!!", "ssh-rsa " + strings.Fields(keyA)[1]} {
		if got, err := Fingerprint(bad); !errors.Is(err, ErrNoKey) {
			t.Errorf("Fingerprint(%q) = %q, %v; want ErrNoKey", bad, got, err)
		}
	}
}

func TestNormalizeFingerprint(t *testing.T) {
	bare := strings.TrimPrefix(fpA, "SHA256:")
	for _, in := range []string{fpA, bare, bare + "=", "sha256:" + bare, " " + fpA + "\n"} {
		if got, ok := NormalizeFingerprint(in); !ok || got != fpA {
			t.Errorf("NormalizeFingerprint(%q) = %q, %v", in, got, ok)
		}
	}
	for _, bad := range []string{"", "SHA256:", "SHA256:abc", "MD5:" + bare, "16:27:ac:a5:76:28:2d:36:63:1b:56:4d:eb:df:a6:48", bare + "AAAA"} {
		if got, ok := NormalizeFingerprint(bad); ok {
			t.Errorf("NormalizeFingerprint(%q) = %q, ok", bad, got)
		}
	}
}

func writeCache(t *testing.T, files map[string]string) keycache.Cache {
	t.Helper()
	c := keycache.Cache{Dir: filepath.Join(t.TempDir(), "keys"), UID: -1, GID: -1}
	if err := os.MkdirAll(c.Dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(c.Dir, name), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

func TestIndexAndHistory(t *testing.T) {
	exp := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	c := writeCache(t, map[string]string{
		"deploy": keycache.Entry{Key: keyA, GitHubUser: "octocat", Expires: time.Time{}}.String() + "\n" +
			keycache.Entry{Key: keyB, GitHubUser: "contractor", Expires: exp}.String() + "\n" +
			"ssh-ed25519 notakey github:broken\n",
		"ubuntu": keycache.Entry{Key: keyA, GitHubUser: "octocat", Expires: time.Time{}}.String() + "\n",
	})
	hist := filepath.Join(t.TempDir(), "fingerprints")
	t1 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	if err := RecordHistory(hist, c, nil, t1); err != nil {
		t.Fatal(err)
	}

	idx, err := NewIndex(c, hist, nil, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	got := idx.Lookup(strings.TrimPrefix(fpA, "SHA256:"))
	want := []Match{
		{LinuxUser: "deploy", GitHubUser: "octocat", Cached: true, Served: true, FirstSeen: t1},
		{LinuxUser: "ubuntu", GitHubUser: "octocat", Cached: true, Served: true, FirstSeen: t1},
	}
	if !slices.Equal(got, want) {
		t.Errorf("Lookup(A) = %+v, want %+v", got, want)
	}
	if got := idx.Lookup(fpB); len(got) != 1 || got[0].GitHubUser != "contractor" || !got[0].Expires.Equal(exp) {
		t.Errorf("Lookup(B) = %+v", got)
	}
	if got := idx.Lookup("SHA256:" + strings.Repeat("A", 43)); got != nil {
		t.Errorf("Lookup(unknown) = %+v", got)
	}
	if got := idx.Lookup("garbage"); got != nil {
		t.Errorf("Lookup(garbage) = %+v", got)
	}

	// The contractor's key is removed; the history still attributes it.
	if err := os.WriteFile(filepath.Join(c.Dir, "deploy"), []byte(keycache.Entry{Key: keyA, GitHubUser: "octocat", Expires: time.Time{}}.String()+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t2 := t1.Add(time.Hour)
	if err := RecordHistory(hist, c, nil, t2); err != nil {
		t.Fatal(err)
	}
	idx, err = NewIndex(c, hist, nil, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if got := idx.Lookup(fpB); len(got) != 1 || got[0].Cached || got[0].GitHubUser != "contractor" || got[0].LinuxUser != "deploy" || !got[0].LastSeen.Equal(t1) {
		t.Errorf("Lookup(B) after removal = %+v", got)
	}
	if got := idx.Lookup(fpA); len(got) != 2 || !got[0].Cached || !got[1].Cached {
		t.Errorf("Lookup(A) should not duplicate history entries: %+v", got)
	}
	entries, err := ReadHistory(hist)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Fingerprint == fpA && (!e.LastSeen.Equal(t2) || !e.FirstSeen.Equal(t1)) {
			t.Errorf("history entry %+v: want first seen %v, last seen %v", e, t1, t2)
		}
	}

	// Entries past the retention period are pruned.
	if err := RecordHistory(hist, c, nil, t1.Add(HistoryRetention+time.Minute)); err != nil {
		t.Fatal(err)
	}
	entries, err = ReadHistory(hist)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Fingerprint == fpB {
			t.Errorf("expired history entry kept: %+v", e)
		}
	}
	if len(entries) != 2 {
		t.Errorf("history = %+v, want 2 entries", entries)
	}
}

func TestReadHistorySkipsMalformed(t *testing.T) {
	p := filepath.Join(t.TempDir(), "fingerprints")
	data := "# comment\n" +
		fpA + " deploy OctoCat - 2026-12-01T10:00:00Z open\n" +
		fpB + " deploy contractor 2026-11-01T10:00:00Z 2026-12-01T10:00:00Z closed\n" +
		fpA + " deploy octocat - not-a-time closed\n" +
		fpA + " deploy octocat yesterday 2026-12-01T10:00:00Z closed\n" +
		fpA + " deploy octocat - 2026-12-01T10:00:00Z maybe\n" +
		fpA + " deploy octocat - 2026-12-01T10:00:00Z\n" + // no state
		"SHA256:short deploy octocat - 2026-12-01T10:00:00Z closed\n" +
		fpA + " ../x octocat - 2026-12-01T10:00:00Z closed\n" +
		fpA + " deploy\n"
	if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := ReadHistory(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].GitHubUser != "octocat" || got[0].LinuxUser != "deploy" || !got[0].FirstSeen.IsZero() ||
		got[1].GitHubUser != "contractor" || !got[1].FirstSeen.Equal(time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)) {
		t.Errorf("ReadHistory = %+v", got)
	}
	if got, err := ReadHistory(filepath.Join(t.TempDir(), "missing")); err != nil || got != nil {
		t.Errorf("ReadHistory(missing) = %+v, %v", got, err)
	}
}

func TestParseAccepted(t *testing.T) {
	l, ok := ParseAccepted("Accepted publickey for deploy from 203.0.113.7 port 51234 ssh2: ED25519 " + fpA)
	if !ok || l.LinuxUser != "deploy" || l.From != "203.0.113.7" || l.Port != 51234 || l.KeyType != "ED25519" || l.Fingerprint != fpA {
		t.Errorf("ParseAccepted = %+v, %v", l, ok)
	}
	l, ok = ParseAccepted("Accepted publickey for root from 2001:db8::1 port 22 ssh2: RSA-CERT " + fpB + " ID alice (serial 1) CA ED25519 SHA256:xyz")
	if !ok || l.From != "2001:db8::1" || l.KeyType != "RSA-CERT" || l.Fingerprint != fpB {
		t.Errorf("ParseAccepted(cert) = %+v, %v", l, ok)
	}
	for _, msg := range []string{
		"Accepted password for deploy from 203.0.113.7 port 51234 ssh2",
		"Failed publickey for deploy from 203.0.113.7 port 51234 ssh2: ED25519 " + fpA,
		"Postponed publickey for deploy from 203.0.113.7 port 51234 ssh2 [preauth]",
		"pam_unix(sshd:session): session opened for user deploy(uid=1001) by (uid=0)",
		"",
	} {
		if l, ok := ParseAccepted(msg); ok {
			t.Errorf("ParseAccepted(%q) = %+v, want no match", msg, l)
		}
	}
}

const sampleJournal = `{"__REALTIME_TIMESTAMP":"1796738531000000","SYSLOG_IDENTIFIER":"sshd","_UID":"0","MESSAGE":"Connection from 203.0.113.7 port 51234 on 10.0.0.1 port 22"}
{"__REALTIME_TIMESTAMP":"1796738531500000","SYSLOG_IDENTIFIER":"sshd","_UID":"0","MESSAGE":"Accepted publickey for deploy from 203.0.113.7 port 51234 ssh2: ED25519 SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"}
{"__REALTIME_TIMESTAMP":"1796738600000000","SYSLOG_IDENTIFIER":"sshd-session","_UID":"0","MESSAGE":[65,99,99,101,112,116,101,100,32,112,117,98,108,105,99,107,101,121,32,102,111,114,32,114,111,111,116,32,102,114,111,109,32,49,46,50,46,51,46,52,32,112,111,114,116,32,50,50,32,115,115,104,50,58,32,69,68,50,53,53,49,57,32,83,72,65,50,53,54,58,120,255]}

{"__REALTIME_TIMESTAMP":"1796738650000000","SYSLOG_IDENTIFIER":"sshd","_UID":"1000","MESSAGE":"Accepted publickey for root from 6.6.6.6 port 1 ssh2: ED25519 SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"}
{"__REALTIME_TIMESTAMP":"1796738660000000","SYSLOG_IDENTIFIER":"sshd","MESSAGE":"Accepted publickey for root from 6.6.6.7 port 1 ssh2: ED25519 SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"}
{"__REALTIME_TIMESTAMP":"1796738700000000","SYSLOG_IDENTIFIER":"sshd","_UID":"0","MESSAGE":"Accepted password for ubuntu from 198.51.100.2 port 40000 ssh2"}
`

func TestParseJournal(t *testing.T) {
	got, err := ParseJournal(strings.NewReader(sampleJournal))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("ParseJournal = %+v, want 2 logins (entries not logged by root must be ignored)", got)
	}
	if got[0].LinuxUser != "deploy" || got[0].Fingerprint != fpA || got[0].Time.Format(time.RFC3339) != "2026-12-08T14:02:11Z" {
		t.Errorf("login 0 = %+v", got[0])
	}
	if got[1].LinuxUser != "root" || got[1].From != "1.2.3.4" || !strings.HasPrefix(got[1].Fingerprint, "SHA256:x") {
		t.Errorf("login 1 (byte-array MESSAGE) = %+v", got[1])
	}
	if _, err := ParseJournal(strings.NewReader("{not json\n")); err == nil {
		t.Error("ParseJournal(garbage) succeeded")
	}
}

func TestReadLogins(t *testing.T) {
	ctx := context.Background()
	var gotArgs []string
	run := func(stdout, stderr string, err error) RunFunc {
		return func(_ context.Context, w io.Writer, name string, args ...string) ([]byte, error) {
			gotArgs = append([]string{name}, args...)
			if _, werr := io.WriteString(w, stdout); werr != nil {
				return []byte(stderr), werr
			}
			return []byte(stderr), err
		}
	}

	logins, err := ReadLogins(ctx, run(sampleJournal, "", nil), "-1h")
	if err != nil || len(logins) != 2 {
		t.Fatalf("ReadLogins = %+v, %v", logins, err)
	}
	if gotArgs[0] != "journalctl" || !slices.Contains(gotArgs, "--since=-1h") ||
		!slices.Contains(gotArgs, "--identifier=sshd") || !slices.Contains(gotArgs, "--identifier=sshd-session") || !slices.Contains(gotArgs, "_UID=0") {
		t.Errorf("journalctl args = %q", gotArgs)
	}

	for _, hint := range []string{
		"No journal files were opened due to insufficient permissions.\n",
		"Hint: You are currently not seeing messages from other users and the system.\n      Users in groups 'adm', 'systemd-journal' can see all messages.\n",
	} {
		if _, err := ReadLogins(ctx, run("", hint, nil), "today"); !errors.Is(err, ErrJournalUnreadable) {
			t.Errorf("ReadLogins with hint %q: err = %v", hint, err)
		}
	}
	if _, err := ReadLogins(ctx, run("", "No journal files were found.\n", nil), "today"); !errors.Is(err, ErrNoJournalFiles) {
		t.Errorf("no journal files: err = %v", err)
	}
	if got, err := ParseJournal(strings.NewReader("-- No entries --\n")); err != nil || got != nil {
		t.Errorf("ParseJournal(no entries) = %+v, %v", got, err)
	}
	// A parse error stops reading and is reported.
	if _, err := ReadLogins(ctx, run("{bad\n"+strings.Repeat(sampleJournal, 1000), "", nil), "today"); err == nil || !strings.Contains(err.Error(), "parsing journal entry") {
		t.Errorf("malformed output: err = %v", err)
	}
	if _, err := ReadLogins(ctx, run("", "", &exec.Error{Name: "journalctl", Err: exec.ErrNotFound}), "today"); !errors.Is(err, ErrNoJournalctl) {
		t.Errorf("missing journalctl: err = %v", err)
	}
	_, err = ReadLogins(ctx, run("", "Failed to parse timestamp: yesterdayy\n", errors.New("exit status 1")), "yesterdayy")
	if err == nil || !strings.Contains(err.Error(), "Failed to parse timestamp") {
		t.Errorf("journalctl failure: err = %v", err)
	}
}

func TestReadHistoryRejectsSpecialFiles(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte(fpA+" deploy octocat - 2026-12-01T10:00:00Z open\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{link, fifo} {
		done := make(chan error, 1)
		go func() { _, err := ReadHistory(p); done <- err }()
		select {
		case err := <-done:
			if !errors.Is(err, keycache.ErrNotRegular) {
				t.Errorf("ReadHistory(%s) err = %v, want ErrNotRegular", filepath.Base(p), err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("ReadHistory(%s) blocked", filepath.Base(p))
		}
	}

	// The next record replaces the planted entries with a regular file.
	c := writeCache(t, map[string]string{"deploy": keycache.Entry{Key: keyB, GitHubUser: "contractor", Expires: time.Time{}}.String() + "\n"})
	for _, p := range []string{link, fifo} {
		if err := RecordHistory(p, c, nil, time.Now()); err != nil {
			t.Fatalf("RecordHistory(%s) = %v", filepath.Base(p), err)
		}
		if got, err := ReadHistory(p); err != nil || len(got) != 1 || got[0].Fingerprint != fpB {
			t.Errorf("ReadHistory(%s) after replace = %+v, %v", filepath.Base(p), got, err)
		}
	}
	if b, _ := os.ReadFile(target); !strings.Contains(string(b), fpA) || strings.Contains(string(b), fpB) {
		t.Errorf("symlink target was modified: %q", b)
	}
}

func TestReadHistoryRejectsOversized(t *testing.T) {
	p := filepath.Join(t.TempDir(), "fingerprints")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	// A sparse file: large on paper, no disk used.
	if err := f.Truncate(MaxHistorySize + 1); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err := ReadHistory(p); !errors.Is(err, ErrHistoryTooLarge) {
		t.Errorf("ReadHistory(oversized) err = %v, want ErrHistoryTooLarge", err)
	}
	c := writeCache(t, map[string]string{"deploy": keycache.Entry{Key: keyA, GitHubUser: "octocat", Expires: time.Time{}}.String() + "\n"})
	if err := RecordHistory(p, c, nil, time.Now()); err != nil {
		t.Fatalf("RecordHistory over oversized file = %v", err)
	}
	if got, err := ReadHistory(p); err != nil || len(got) != 1 {
		t.Errorf("ReadHistory after replace = %+v, %v", got, err)
	}
}

// A key that moves from one GitHub account to another is attributed by who
// held it at the time of the login.
func TestLookupAtFollowsOwnership(t *testing.T) {
	t0 := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)   // alice's key first cached
	t1 := time.Date(2026, 11, 10, 0, 0, 0, 0, time.UTC)  // last sync that saw it as alice's
	t2 := time.Date(2026, 11, 10, 0, 15, 0, 0, time.UTC) // first sync that saw it as bob's
	c := writeCache(t, map[string]string{"deploy": keycache.Entry{Key: keyA, GitHubUser: "bob", Expires: time.Time{}}.String() + "\n"})
	hist := filepath.Join(t.TempDir(), "fingerprints")
	data := fpA + " deploy alice " + t0.Format(time.RFC3339) + " " + t1.Format(time.RFC3339) + " closed\n" +
		fpA + " deploy bob " + t2.Format(time.RFC3339) + " " + t2.Format(time.RFC3339) + " open\n"
	if err := os.WriteFile(hist, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
	idx, err := NewIndex(c, hist, nil, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	owners := func(ms []Match) []string {
		var out []string
		for _, m := range ms {
			out = append(out, m.GitHubUser)
		}
		return out
	}
	for _, tc := range []struct {
		at      time.Time
		want    []string
		certain bool
	}{
		{t0.Add(-time.Hour), nil, true},                     // before anyone had it via gh-sks
		{t0.Add(time.Hour), []string{"alice"}, true},        // alice held it
		{t1.Add(5 * time.Minute), []string{"alice"}, false}, // between syncs: alice may already have lost it
		{t2.Add(time.Hour), []string{"bob"}, true},          // bob holds it now
		{time.Time{}, []string{"bob", "alice"}, true},       // no time: every owner
	} {
		got, certain := idx.LookupAt(fpA, "deploy", tc.at)
		if !slices.Equal(owners(got), tc.want) || certain != tc.certain {
			t.Errorf("LookupAt(%v) = %v, %v; want %v, %v", tc.at, owners(got), certain, tc.want, tc.certain)
		}
	}
}

// Keys already cached when the history starts have an unknown first-seen
// time, so they match logins from before the history began.
func TestSeedHistoryLeavesFirstSeenUnknown(t *testing.T) {
	c := writeCache(t, map[string]string{"deploy": keycache.Entry{Key: keyA, GitHubUser: "octocat", Expires: time.Time{}}.String() + "\n"})
	hist := filepath.Join(t.TempDir(), "fingerprints")
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	if err := SeedHistory(hist, c, nil, now); err != nil {
		t.Fatal(err)
	}
	if err := RecordHistory(hist, c, nil, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	got, err := ReadHistory(hist)
	if err != nil || len(got) != 1 || !got[0].FirstSeen.IsZero() || !got[0].LastSeen.Equal(now.Add(time.Hour)) {
		t.Fatalf("history = %+v, %v", got, err)
	}
	idx, err := NewIndex(c, hist, nil, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if ms, certain := idx.LookupAt(fpA, "deploy", now.Add(-30*24*time.Hour)); len(ms) != 1 || !certain {
		t.Errorf("LookupAt(before history) = %+v, %v", ms, certain)
	}
}

// A key removed and later added back gets a separate period for each time it
// was cached, so logins in the gap are not attributed to it.
func TestHistoryKeepsSeparatePeriods(t *testing.T) {
	hist := filepath.Join(t.TempDir(), "fingerprints")
	c := writeCache(t, nil)
	base := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	step := func(i int) time.Time { return base.Add(time.Duration(i) * 24 * time.Hour) }
	setOwner := func(gh string) {
		if err := os.WriteFile(filepath.Join(c.Dir, "deploy"), []byte(keycache.Entry{Key: keyA, GitHubUser: gh, Expires: time.Time{}}.String()+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// alice holds the key on days 0-2, bob on days 3-5, alice again from day 6.
	for i, owner := range []string{"alice", "alice", "alice", "bob", "bob", "bob", "alice", "alice"} {
		setOwner(owner)
		if err := RecordHistory(hist, c, nil, step(i)); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := ReadHistory(hist)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 {
		t.Fatalf("history = %+v, want 3 periods", entries)
	}
	idx, err := NewIndex(c, hist, nil, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		day     float64
		want    string
		certain bool
	}{
		{1, "alice", true},
		{2.5, "alice", false}, // after alice's last sighting, before bob's first
		{4, "bob", true},      // alice's later period must not cover bob's
		{5.5, "bob", false},
		{7, "alice", true},
	} {
		at := base.Add(time.Duration(tc.day * float64(24*time.Hour)))
		got, certain := idx.LookupAt(fpA, "deploy", at)
		if len(got) != 1 || got[0].GitHubUser != tc.want || certain != tc.certain {
			t.Errorf("day %v: LookupAt = %+v, %v; want %s, %v", tc.day, got, certain, tc.want, tc.certain)
		}
	}
}

// An owner on the Linux account that logged in is preferred, even if only
// uncertain, over a certain owner on another account.
func TestLookupAtPrefersSameAccount(t *testing.T) {
	t0 := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	t1 := t0.Add(24 * time.Hour)
	c := writeCache(t, map[string]string{"ubuntu": keycache.Entry{Key: keyA, GitHubUser: "octocat", Expires: time.Time{}}.String() + "\n"})
	hist := filepath.Join(t.TempDir(), "fingerprints")
	data := fpA + " ubuntu octocat - " + t1.Format(time.RFC3339) + " open\n" +
		fpA + " deploy contractor - " + t0.Format(time.RFC3339) + " closed\n"
	if err := os.WriteFile(hist, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
	idx, err := NewIndex(c, hist, nil, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	got, certain := idx.LookupAt(fpA, "deploy", t0.Add(time.Hour))
	if len(got) != 1 || got[0].GitHubUser != "contractor" || certain {
		t.Errorf("LookupAt(deploy) = %+v, %v; want contractor, uncertain", got, certain)
	}
	got, certain = idx.LookupAt(fpA, "root", t0.Add(time.Hour))
	if len(got) != 1 || got[0].GitHubUser != "octocat" || !certain {
		t.Errorf("LookupAt(other account) = %+v, %v; want octocat, certain", got, certain)
	}
}

// Oversized or non-regular cache entries are skipped, not read.
func TestIndexSkipsBogusCacheEntries(t *testing.T) {
	c := writeCache(t, map[string]string{"deploy": keycache.Entry{Key: keyA, GitHubUser: "octocat", Expires: time.Time{}}.String() + "\n"})
	f, err := os.Create(filepath.Join(c.Dir, "huge"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(keycache.MaxEntrySize + 1); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if err := syscall.Mkfifo(filepath.Join(c.Dir, "fifo"), 0o644); err != nil {
		t.Fatal(err)
	}
	idx, err := NewIndex(c, "", nil, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if got := idx.Lookup(fpA); len(got) != 1 {
		t.Errorf("Lookup = %+v", got)
	}
}

// Seeding and recording in the same second must not leave a period open for
// a key the sync removed in between; if the key returns later it starts a
// new period instead of covering the gap.
func TestSameSecondRecordingClosesRemovedPeriod(t *testing.T) {
	hist := filepath.Join(t.TempDir(), "fingerprints")
	c := writeCache(t, map[string]string{"deploy": keycache.Entry{Key: keyA, GitHubUser: "octocat", Expires: time.Time{}}.String() + "\n"})
	t0 := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	if err := SeedHistory(hist, c, nil, t0); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(c.Dir, "deploy")); err != nil {
		t.Fatal(err)
	}
	if err := RecordHistory(hist, c, nil, t0.Add(500*time.Millisecond)); err != nil { // same second
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(c.Dir, "deploy"), []byte(keycache.Entry{Key: keyA, GitHubUser: "octocat", Expires: time.Time{}}.String()+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t1 := t0.Add(10 * 24 * time.Hour)
	if err := RecordHistory(hist, c, nil, t1); err != nil {
		t.Fatal(err)
	}
	entries, err := ReadHistory(hist)
	if err != nil || len(entries) != 2 {
		t.Fatalf("history = %+v, %v; want 2 periods", entries, err)
	}
	idx, err := NewIndex(c, hist, nil, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if _, certain := idx.LookupAt(fpA, "deploy", t0.Add(5*24*time.Hour)); certain {
		t.Error("login in the gap attributed with certainty")
	}
}

// Cache lines that carry a sync time (max_stale tracking) are attributed
// like any other: the owner and expiration come from the parsed entry.
func TestIndexReadsLinesWithSyncTime(t *testing.T) {
	exp := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	line := keycache.Entry{Key: keyA, GitHubUser: "octocat",
		Synced: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), Expires: exp}.String()
	c := writeCache(t, map[string]string{"deploy": line + "\n"})
	idx, err := NewIndex(c, "", nil, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	got := idx.Lookup(fpA)
	if len(got) != 1 || got[0].LinuxUser != "deploy" || got[0].GitHubUser != "octocat" || !got[0].Expires.Equal(exp) || !got[0].Cached {
		t.Errorf("Lookup = %+v, want deploy/octocat expiring %s", got, exp)
	}
}

// A key kept in the cache past its max_stale is not served, so a login with
// a fingerprint it shares with another user's fresh key belongs to the fresh
// user only.
func TestStaleCachedKeyIsNotAnOwner(t *testing.T) {
	t1 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	c := writeCache(t, map[string]string{
		"deploy": keycache.Entry{Key: keyA, GitHubUser: "stale", Synced: t1}.String() + "\n" +
			keycache.Entry{Key: keyA, GitHubUser: "fresh", Synced: t1}.String() + "\n",
	})
	policies := policiesFor(t, "deploy stale max_stale=1h\ndeploy fresh max_stale=off\n")
	hist := filepath.Join(t.TempDir(), "fingerprints")
	if err := RecordHistory(hist, c, policies, t1); err != nil {
		t.Fatal(err)
	}
	t2 := t1.Add(2 * time.Hour) // past the stale user's cutoff
	login := t2.Add(time.Minute)

	owners := func(idx Index, at time.Time) []string {
		t.Helper()
		ms, certain := idx.LookupAt(fpA, "deploy", at)
		if !certain {
			t.Errorf("LookupAt(%v) is uncertain: %+v", at, ms)
		}
		var names []string
		for _, m := range ms {
			names = append(names, m.GitHubUser)
		}
		slices.Sort(names)
		return names
	}

	// Before any sync records the cutoff, the open period ends at the last
	// recording for the stale key.
	idx, err := NewIndex(c, hist, policies, login)
	if err != nil {
		t.Fatal(err)
	}
	if got := owners(idx, login); !slices.Equal(got, []string{"fresh"}) {
		t.Errorf("owners before recording = %v, want [fresh]", got)
	}
	if got := owners(idx, t1); !slices.Equal(got, []string{"fresh", "stale"}) {
		t.Errorf("owners while both served = %v, want [fresh stale]", got)
	}

	if err := RecordHistory(hist, c, policies, t2); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(hist)
	if err != nil {
		t.Fatal(err)
	}
	cutoff := t1.Add(time.Hour)
	if want := fpA + " deploy stale " + t1.Format(time.RFC3339) + " " + cutoff.Format(time.RFC3339) + " closed"; !strings.Contains(string(b), want) {
		t.Errorf("history does not close the stale period:\n%s", b)
	}
	idx, err = NewIndex(c, hist, policies, login)
	if err != nil {
		t.Fatal(err)
	}
	if got := owners(idx, login); !slices.Equal(got, []string{"fresh"}) {
		t.Errorf("owners after recording = %v, want [fresh]", got)
	}
	for _, m := range idx.Lookup(fpA) {
		if m.GitHubUser == "stale" && (!m.Cached || m.Served || !m.LastSeen.Equal(cutoff)) {
			t.Errorf("stale match = %+v, want cached, not served, last seen %v", m, cutoff)
		}
	}
	// A login after the last recording but before the cutoff could still
	// have used the stale key.
	if got := owners(idx, cutoff.Add(-time.Minute)); !slices.Equal(got, []string{"fresh", "stale"}) {
		t.Errorf("owners just before the cutoff = %v, want [fresh stale]", got)
	}
}

// A key served again after its period closed (max_stale raised, say) may
// hold it from the end of that period on, but no sync recorded when it
// resumed, so logins after that end are uncertain; earlier ones are not.
func TestResumedKeyDoesNotOwnTheGap(t *testing.T) {
	t1 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(2 * time.Hour)
	c := writeCache(t, map[string]string{
		"deploy": keycache.Entry{Key: keyA, GitHubUser: "stale", Synced: t1}.String() + "\n" +
			keycache.Entry{Key: keyA, GitHubUser: "fresh", Synced: t2}.String() + "\n",
	})
	hist := filepath.Join(t.TempDir(), "fingerprints")
	if err := os.WriteFile(hist, []byte(
		fpA+" deploy stale - "+t1.Format(time.RFC3339)+" closed\n"+
			fpA+" deploy fresh - "+t2.Format(time.RFC3339)+" open\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	idx, err := NewIndex(c, hist, nil, t2.Add(time.Minute)) // both served now
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		at      time.Time
		want    []string
		certain bool
	}{
		{t1.Add(-time.Hour), []string{"fresh", "stale"}, true},
		{t1.Add(30 * time.Minute), []string{"fresh", "stale"}, false}, // the gap
		{t2.Add(time.Second), []string{"fresh", "stale"}, false},
	} {
		ms, certain := idx.LookupAt(fpA, "deploy", tc.at)
		if certain != tc.certain {
			t.Errorf("certain at %v = %v, want %v", tc.at, certain, tc.certain)
		}
		var names []string
		for _, m := range ms {
			names = append(names, m.GitHubUser)
		}
		slices.Sort(names)
		names = slices.Compact(names)
		if !slices.Equal(names, tc.want) {
			t.Errorf("owners at %v = %v, want %v", tc.at, names, tc.want)
		}
	}
}

// A cached grant past its expiration is refused at login even if a current
// mapping (extended by hand, say) grants the pair, so it owns nothing.
func TestExpiredCachedGrantIsNotServed(t *testing.T) {
	t1 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	c := writeCache(t, map[string]string{
		"deploy": keycache.Entry{Key: keyA, GitHubUser: "contractor", Synced: t1, Expires: t1.Add(time.Hour)}.String() + "\n",
	})
	grantAll := policiesFor(t, "deploy contractor max_stale=off\n")
	idx, err := NewIndex(c, "", grantAll, t1.Add(2*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if got := idx.Lookup(fpA); len(got) != 1 || got[0].Served {
		t.Errorf("Lookup = %+v, want one unserved match", got)
	}
}

// Seeding keeps keys that are cached but no longer served as closed
// periods, since the sync that follows drops them from the cache.
func TestSeedHistoryKeepsUnservedKeys(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	c := writeCache(t, map[string]string{
		"deploy": keycache.Entry{Key: keyA, GitHubUser: "gone"}.String() + "\n" +
			keycache.Entry{Key: keyB, GitHubUser: "kept"}.String() + "\n",
	})
	policies := policiesFor(t, "deploy kept max_stale=off\n")
	hist := filepath.Join(t.TempDir(), "fingerprints")
	if err := SeedHistory(hist, c, policies, now); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(hist)
	if err != nil {
		t.Fatal(err)
	}
	ts := now.Format(time.RFC3339)
	for _, want := range []string{fpA + " deploy gone - " + ts + " closed", fpB + " deploy kept - " + ts + " open"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("history lacks %q:\n%s", want, b)
		}
	}
	// A later recording does not keep unserved keys.
	if err := os.Remove(hist); err != nil {
		t.Fatal(err)
	}
	if err := RecordHistory(hist, c, policies, now); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(hist); strings.Contains(string(b), "gone") {
		t.Errorf("RecordHistory recorded an unserved key:\n%s", b)
	}
}

// policiesFor judges cached keys by a mapping file's text, as sync does.
func policiesFor(t *testing.T, mappings string) Policies {
	t.Helper()
	f, err := config.Parse(strings.NewReader(mappings))
	if err != nil {
		t.Fatal(err)
	}
	pairs := f.Pairs()
	return func(linuxUser, githubUser string, synced, now time.Time) (bool, time.Time) {
		return pairs.ServedUntil(linuxUser, githubUser, synced, config.Settings{}, now)
	}
}

// readHist returns the history file's contents.
func readHist(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// A period ends when logins stopped accepting the key by every line of the
// mapping file, expired ones included, and at the earlier of the max_stale
// cutoff and the cached grant's expiration.
func TestHistoryEndsWhenServiceEnded(t *testing.T) {
	synced := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	at := func(h int) time.Time { return synced.Add(time.Duration(h) * time.Hour) }
	for _, tc := range []struct {
		name, mappings string
		expires        time.Time
		end            time.Time
	}{
		{"an expiring line with max_stale off outlasts a 1h line",
			"deploy u max_stale=off expires=2026-12-01T12:00:00Z\ndeploy u max_stale=1h\n", time.Time{}, at(2)},
		{"cutoff before the cached expiration",
			"deploy u max_stale=1h expires=2026-12-01T15:00:00Z\n", at(3), at(1)},
		{"cached expiration before the cutoff",
			"deploy u max_stale=5h\n", at(3), at(3)},
	} {
		c := writeCache(t, map[string]string{"deploy": keycache.Entry{Key: keyA, GitHubUser: "u", Synced: synced, Expires: tc.expires}.String() + "\n"})
		hist := filepath.Join(t.TempDir(), "fingerprints")
		policies := policiesFor(t, tc.mappings)
		if err := RecordHistory(hist, c, policies, synced); err != nil {
			t.Fatal(err)
		}
		if err := RecordHistory(hist, c, policies, at(6)); err != nil {
			t.Fatal(err)
		}
		want := fpA + " deploy u " + synced.Format(time.RFC3339) + " " + tc.end.Format(time.RFC3339) + " closed"
		if got := readHist(t, hist); !strings.Contains(got, want) {
			t.Errorf("%s: history lacks %q:\n%s", tc.name, want, got)
		}
	}
}

// A closed period keeps its recorded end: raising max_stale later says
// nothing about when the key stopped being served then.
func TestClosedPeriodKeepsItsEnd(t *testing.T) {
	synced := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	c := writeCache(t, map[string]string{"deploy": keycache.Entry{Key: keyA, GitHubUser: "u", Synced: synced}.String() + "\n"})
	hist := filepath.Join(t.TempDir(), "fingerprints")
	if err := os.WriteFile(hist, []byte(fpA+" deploy u 2026-12-01T10:00:00Z 2026-12-01T11:00:00Z closed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Now 2h, but at 14:00 the key is still stale.
	idx, err := NewIndex(c, hist, policiesFor(t, "deploy u max_stale=2h\n"), synced.Add(4*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if got := idx.Lookup(fpA); len(got) != 1 || !got[0].LastSeen.Equal(synced.Add(time.Hour)) {
		t.Errorf("Lookup = %+v, want one match last seen at 11:00", got)
	}
}

// A key served again after a hand edit (max_stale raised) at a time no
// recording saw keeps that uncertainty once a recording starts its new
// period, and the history file round-trips it.
func TestResumedPeriodKeepsUncertainStart(t *testing.T) {
	synced := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	at := func(h int) time.Time { return synced.Add(time.Duration(h) * time.Hour) }
	c := writeCache(t, map[string]string{"deploy": keycache.Entry{Key: keyA, GitHubUser: "u", Synced: synced}.String() + "\n"})
	hist := filepath.Join(t.TempDir(), "fingerprints")
	strict, loose := policiesFor(t, "deploy u max_stale=1h\n"), policiesFor(t, "deploy u max_stale=off\n")
	for _, step := range []struct {
		p  Policies
		at time.Time
	}{{strict, at(0)}, {strict, at(2)}, {loose, at(4)}} {
		if err := RecordHistory(hist, c, step.p, step.at); err != nil {
			t.Fatal(err)
		}
	}
	want := fpA + " deploy u " + at(1).Format(time.RFC3339) + "~" + at(4).Format(time.RFC3339) + " " + at(4).Format(time.RFC3339) + " open"
	if got := readHist(t, hist); !strings.Contains(got, want) {
		t.Fatalf("history lacks %q:\n%s", want, got)
	}
	idx, err := NewIndex(c, hist, loose, at(5))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		at             time.Time
		owned, certain bool
	}{
		{at(0).Add(30 * time.Minute), true, true}, // first period
		{at(3), true, false},                      // between cutoff and the recording
		{at(4).Add(time.Minute), true, true},      // resumed period, recorded
	} {
		ms, certain := idx.LookupAt(fpA, "deploy", tc.at)
		if owned := len(ms) > 0; owned != tc.owned || certain != tc.certain {
			t.Errorf("at %v: owned %v certain %v, want %v %v (%+v)", tc.at, owned, certain, tc.owned, tc.certain, ms)
		}
	}
}

// Retention drops only periods that ended: an open period older than
// HistoryRetention (max_stale off, no sync for months) survives a
// transition-only pass, and the next recording extends it.
func TestRetentionKeepsOpenPeriods(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c := writeCache(t, map[string]string{"deploy": keycache.Entry{Key: keyA, GitHubUser: "u", Synced: t0}.String() + "\n"})
	hist := filepath.Join(t.TempDir(), "fingerprints")
	ts := t0.Format(time.RFC3339)
	if err := os.WriteFile(hist, []byte(fpA+" deploy u "+ts+" "+ts+" open\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	policies := policiesFor(t, "deploy u max_stale=off\n")
	now := t0.Add(HistoryRetention + 24*time.Hour)
	if err := NoteChanges(hist, c, policies, now); err != nil {
		t.Fatal(err)
	}
	if err := RecordHistory(hist, c, policies, now); err != nil {
		t.Fatal(err)
	}
	if want := fpA + " deploy u " + ts + " " + now.Format(time.RFC3339) + " open"; !strings.Contains(readHist(t, hist), want) {
		t.Errorf("history lacks %q:\n%s", want, readHist(t, hist))
	}
}

// When a sync closes one period and opens the next at the same second, the
// open one is the owner's latest.
func TestLatestPrefersOpenPeriodOnTie(t *testing.T) {
	ts := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	for _, entries := range [][]HistoryEntry{
		{{Fingerprint: fpA, LinuxUser: "d", GitHubUser: "u", LastSeen: ts}, {Fingerprint: fpA, LinuxUser: "d", GitHubUser: "u", LastSeen: ts, Open: true}},
		{{Fingerprint: fpA, LinuxUser: "d", GitHubUser: "u", LastSeen: ts, Open: true}, {Fingerprint: fpA, LinuxUser: "d", GitHubUser: "u", LastSeen: ts}},
	} {
		i := latestEntries(entries)[ownerKey{fpA, "d", "u"}]
		if !entries[i].Open {
			t.Errorf("latestEntries picked the closed period of %+v", entries)
		}
	}
}

func TestIndexWithheldAndCoalescedEntries(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	soon := now.Add(time.Hour)
	later := now.Add(48 * time.Hour)
	restricted := keycache.Entry{Key: keyA, GitHubUser: "octocat", From: "10.8.0.0/16", Withheld: true}
	open := keycache.Entry{Key: keyA, GitHubUser: "contractor", Withheld: true}
	// The same owner twice with different restrictions and expiries.
	b1 := keycache.Entry{Key: keyB, GitHubUser: "octocat", From: "10.8.0.0/16", Expires: soon}
	b2 := keycache.Entry{Key: keyB, GitHubUser: "octocat", From: "10.8.0.0/16", Expires: later}
	c := writeCache(t, map[string]string{
		"deploy": restricted.String() + "\n" + open.String() + "\n" + b1.String() + "\n" + b2.String() + "\n",
	})
	idx, err := NewIndex(c, filepath.Join(t.TempDir(), "fingerprints"), nil, now)
	if err != nil {
		t.Fatal(err)
	}
	got := idx.Lookup(fpA)
	if len(got) != 2 {
		t.Fatalf("Lookup(A) = %+v, want 2 matches", got)
	}
	for _, m := range got {
		if !m.Cached || !m.Withheld {
			t.Errorf("Lookup(A) match %+v: want cached and withheld", m)
		}
	}
	got = idx.Lookup(fpB)
	if len(got) != 1 || got[0].Withheld || !got[0].Expires.Equal(later) {
		t.Errorf("Lookup(B) = %+v, want one served match expiring %v", got, later)
	}
}

func TestIndexMarksKeysWithheldByDamage(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	held := keycache.Entry{Key: keyA, GitHubUser: "octocat", From: "10.8.0.0/16", Withheld: true}
	conflict := keycache.Entry{Key: keyB, GitHubUser: "octocat", From: "10.8.0.0/16", Withheld: true}
	other := keycache.Entry{Key: keyB, GitHubUser: "contractor", Withheld: true}
	c := writeCache(t, map[string]string{
		"deploy": held.String() + "\n" + conflict.String() + "\n" + other.String() + "\n" + `from="bad" ssh-ed25519 X github:z` + "\n",
	})
	idx, err := NewIndex(c, "", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	if got := idx.Lookup(fpA); len(got) != 1 || !got[0].Withheld || !got[0].Damaged {
		t.Errorf("Lookup(A) = %+v, want withheld by damage", got)
	}
	for _, m := range idx.Lookup(fpB) {
		if !m.Withheld || m.Damaged {
			t.Errorf("Lookup(B) match %+v, want withheld by conflict", m)
		}
	}
}

func TestIndexKeepsReasonOfSelectedExpiry(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	// An expired unmarked line, then a live withheld one held back only by
	// the damaged last line.
	old := keycache.Entry{Key: keyA, GitHubUser: "octocat", Expires: now.Add(-time.Hour)}
	held := keycache.Entry{Key: keyA, GitHubUser: "octocat", From: "10.8.0.0/16", Withheld: true}
	c := writeCache(t, map[string]string{
		"deploy": old.String() + "\n" + held.String() + "\n" + `from="bad" ssh-ed25519 X github:z` + "\n",
	})
	idx, err := NewIndex(c, "", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	if got := idx.Lookup(fpA); len(got) != 1 || !got[0].Withheld || !got[0].Damaged || !got[0].Expires.IsZero() {
		t.Errorf("Lookup(A) = %+v, want live, withheld by damage", got)
	}
}

// One owner holding a key through several cached lines (one per from=
// restriction) keeps one open period while any line is served, whatever
// order the lines are in.
func TestHistoryMergesLinesOfOneOwner(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	expired := keycache.Entry{Key: keyA, GitHubUser: "octocat", Synced: now, From: "10.8.0.0/16", Expires: now.Add(-time.Hour)}
	live := keycache.Entry{Key: keyA, GitHubUser: "octocat", Synced: now, From: "10.9.0.0/16"}
	for _, lines := range [][]keycache.Entry{{expired, live}, {live, expired}} {
		c := writeCache(t, map[string]string{"deploy": lines[0].String() + "\n" + lines[1].String() + "\n"})
		hist := filepath.Join(t.TempDir(), "fingerprints")
		for _, at := range []time.Time{now, now.Add(time.Minute)} {
			if err := RecordHistory(hist, c, nil, at); err != nil {
				t.Fatal(err)
			}
		}
		want := fpA + " deploy octocat " + now.Format(time.RFC3339) + " " + now.Add(time.Minute).Format(time.RFC3339) + " open\n"
		if got := readHist(t, hist); !strings.HasSuffix(got, want) || strings.Count(got, fpA) != 1 {
			t.Errorf("lines %v: history = %q, want one period %q", lines, got, want)
		}
		idx, err := NewIndex(c, hist, nil, now.Add(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		if got := idx.Lookup(fpA); len(got) != 1 || !got[0].Served || !got[0].Expires.IsZero() || got[0].Withheld {
			t.Errorf("lines %v: Lookup = %+v, want one served match without expiry", lines, got)
		}
	}
}
