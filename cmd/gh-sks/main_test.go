package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BenDutton/gh-sks/internal/config"
	"github.com/BenDutton/gh-sks/internal/setup"
	"github.com/BenDutton/gh-sks/internal/syncstate"
)

func TestRunUsageAndVersion(t *testing.T) {
	ctx := context.Background()
	var out, errBuf bytes.Buffer

	if code := run(ctx, nil, &out, &errBuf); code != 2 {
		t.Errorf("no args exit = %d, want 2", code)
	}
	if code := run(ctx, []string{"unknown"}, &out, &errBuf); code != 2 {
		t.Errorf("unknown exit = %d, want 2", code)
	}

	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"version"}, &out, &errBuf); code != 0 || !strings.HasPrefix(out.String(), "gh-sks ") {
		t.Errorf("version = %d, %q", code, out.String())
	}

	out.Reset()
	if code := run(ctx, []string{"help"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "Usage:") {
		t.Errorf("help = %d, %q", code, out.String())
	}
}

func TestAppListAndKeys(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "users")
	cacheDir := filepath.Join(dir, "keys")
	if err := os.WriteFile(cfg, []byte("alice octocat\nbob defunkt\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, "alice"), []byte("ssh-ed25519 A github:octocat\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	a := &app{
		paths:  setup.Paths{ConfigFile: cfg, CacheDir: cacheDir},
		stdout: &out,
		stderr: &errBuf,
		log:    slog.New(slog.NewTextHandler(&errBuf, nil)),
	}

	if err := a.list(nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "alice") || !strings.Contains(out.String(), "octocat") {
		t.Errorf("list output = %q", out.String())
	}

	out.Reset()
	if err := a.keys([]string{"alice"}); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "ssh-ed25519 A github:octocat\n" {
		t.Errorf("keys(alice) = %q", got)
	}

	out.Reset()
	if err := a.keys([]string{"nobody"}); err != nil {
		t.Fatal(err)
	}
	if out.Len() != 0 {
		t.Errorf("keys(nobody) = %q, want empty", out.String())
	}
}

func TestConsoleHandler(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(&consoleHandler{mu: &sync.Mutex{}, w: &buf, level: slog.LevelInfo})
	log.With("linux_user", "alice").Info("Updated cached keys", "keys", 2)
	log.Error("Failed to fetch keys", "github_user", "bob", "err", errors.New("timeout"))
	log.Debug("ignored")

	want := "INFO   Updated cached keys  linux_user=alice keys=2\n" +
		"ERROR  Failed to fetch keys  github_user=bob: timeout\n"
	if buf.String() != want {
		t.Errorf("got:\n%q\nwant:\n%q", buf.String(), want)
	}

	buf.Reset()
	jlog := slog.New(&consoleHandler{mu: &sync.Mutex{}, w: &buf, level: slog.LevelInfo, journal: true})
	jlog.Warn("Check config", "path", "/etc/ssh/sshd_config")
	wantJ := "<4>WARN   Check config  path=/etc/ssh/sshd_config\n"
	if buf.String() != wantJ {
		t.Errorf("journal got:\n%q\nwant:\n%q", buf.String(), wantJ)
	}
}

// newLogger colours console output when colour is forced, but leaves
// journal output plain because journalctl colours by priority itself.
func TestNewLoggerColour(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	t.Setenv("CLICOLOR_FORCE", "")
	t.Setenv("FORCE_COLOR", "1")

	var buf bytes.Buffer
	t.Setenv("JOURNAL_STREAM", "")
	newLogger(&buf).Error("Failed to fetch keys", "github_user", "bob", "err", errors.New("timeout"))
	want := "\x1b[31mERROR\x1b[0m  Failed to fetch keys  \x1b[02mgithub_user=bob\x1b[0m: timeout\n"
	if buf.String() != want {
		t.Errorf("console got:\n%q\nwant:\n%q", buf.String(), want)
	}

	buf.Reset()
	t.Setenv("JOURNAL_STREAM", "8:12345")
	newLogger(&buf).Warn("Check config", "path", "/etc/ssh/sshd_config")
	wantJ := "<4>WARN   Check config  path=/etc/ssh/sshd_config\n"
	if buf.String() != wantJ {
		t.Errorf("journal got:\n%q\nwant:\n%q", buf.String(), wantJ)
	}
}

func TestStatusRejectsArguments(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run(context.Background(), []string{"status", "extra"}, &out, &errBuf); code != 2 {
		t.Errorf("status extra exit = %d, want 2", code)
	}
}

func TestKeysEnforcesExpiryOffline(t *testing.T) {
	dir := t.TempDir()
	cacheDir := filepath.Join(dir, "keys")
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cached := "ssh-ed25519 PERM github:octocat\n" +
		"ssh-ed25519 TEMP github:defunkt expires=2025-06-30T15:00:00Z\n"
	if err := os.WriteFile(filepath.Join(cacheDir, "alice"), []byte(cached), 0o644); err != nil {
		t.Fatal(err)
	}
	// No config file and no network: keys must rely on the cache alone.
	var out, errBuf bytes.Buffer
	exp := time.Date(2025, 6, 30, 15, 0, 0, 0, time.UTC)
	a := &app{
		paths:  setup.Paths{ConfigFile: filepath.Join(dir, "missing"), CacheDir: cacheDir},
		stdout: &out,
		stderr: &errBuf,
		log:    slog.New(slog.NewTextHandler(&errBuf, nil)),
	}

	a.clock = func() time.Time { return exp.Add(-time.Second) }
	if err := a.keys([]string{"alice"}); err != nil {
		t.Fatal(err)
	}
	if out.String() != cached {
		t.Errorf("keys before expiry = %q, want %q", out.String(), cached)
	}

	out.Reset()
	a.clock = func() time.Time { return exp }
	if err := a.keys([]string{"alice"}); err != nil {
		t.Fatal(err)
	}
	if want := "ssh-ed25519 PERM github:octocat\n"; out.String() != want {
		t.Errorf("keys at expiry = %q, want %q", out.String(), want)
	}
}

func TestAddArgs(t *testing.T) {
	now := time.Date(2025, 6, 30, 15, 0, 0, 0, time.UTC)
	a := &app{clock: func() time.Time { return now }}
	exp := time.Date(2025, 7, 1, 0, 0, 0, 0, time.UTC)
	for _, args := range [][]string{
		{"ubuntu", "OctoCat", "--expires", "2025-07-01T00:00:00Z"},
		{"ubuntu", "octocat", "--expires=2025-07-01T02:00:00+02:00"},
		{"--expires", "2025-07-01T00:00:00Z", "ubuntu", "octocat"},
	} {
		m, err := a.addArgs(args)
		if err != nil || m.LinuxUser != "ubuntu" || m.GitHubUser != "octocat" || !m.Expires.Equal(exp) {
			t.Errorf("addArgs(%q) = %+v, %v", args, m, err)
		}
	}
	if m, err := a.addArgs([]string{"ubuntu", "octocat"}); err != nil || !m.Expires.IsZero() {
		t.Errorf("addArgs without expiry = %+v, %v", m, err)
	}
	for _, args := range [][]string{
		{"ubuntu", "octocat", "--expires"},
		{"ubuntu", "octocat", "--expires", "2025-07-01"},
		{"ubuntu", "octocat", "--expires", "2025-06-30T15:00:00Z"}, // not in the future
		{"ubuntu", "octocat", "--expires", "2025-07-01T00:00:00Z", "--expires", "2025-07-02T00:00:00Z"},
		{"ubuntu", "octocat", "--bogus"},
		{"ubuntu", "--expires", "2025-07-01T00:00:00Z"},
	} {
		var ue usageError
		if _, err := a.addArgs(args); !errors.As(err, &ue) {
			t.Errorf("addArgs(%q) err = %v, want usage error", args, err)
		}
	}
}

func TestListShowsExpiry(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "users")
	if err := os.WriteFile(cfg, []byte("alice octocat\nbob defunkt expires=2025-06-30T15:00:00Z\ncarol ghost expires=2025-07-01T00:00:00Z\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	a := &app{
		paths:  setup.Paths{ConfigFile: cfg},
		stdout: &out,
		clock:  func() time.Time { return time.Date(2025, 6, 30, 15, 0, 0, 0, time.UTC) },
	}
	if err := a.list(nil); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"EXPIRES", "never", "2025-06-30T15:00:00Z (expired)", "2025-07-01T00:00:00Z "} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("list output missing %q:\n%s", want, out.String())
		}
	}
}

func TestKeysEnforcesMaxStaleOffline(t *testing.T) {
	dir := t.TempDir()
	cacheDir := filepath.Join(dir, "keys")
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "users")
	settings := filepath.Join(dir, "gh-sks.conf")
	if err := os.WriteFile(cfg, []byte("alice short max_stale=1h\nalice global\nalice never max_stale=off\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cached := "ssh-ed25519 SHORT synced=2025-06-30T12:00:00Z github:short\n" +
		"ssh-ed25519 GLOBAL synced=2025-06-30T12:00:00Z github:global\n" +
		"ssh-ed25519 NEVER synced=2025-06-30T12:00:00Z github:never\n" +
		"ssh-ed25519 UNMAPPED synced=2025-06-30T12:00:00Z github:removed\n" +
		"ssh-ed25519 LEGACY github:global\n"
	if err := os.WriteFile(filepath.Join(cacheDir, "alice"), []byte(cached), 0o644); err != nil {
		t.Fatal(err)
	}
	synced := time.Date(2025, 6, 30, 12, 0, 0, 0, time.UTC)
	var out bytes.Buffer
	a := &app{
		paths:  setup.Paths{ConfigFile: cfg, SettingsFile: settings, CacheDir: cacheDir},
		stdout: &out,
		log:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	served := func(now time.Time) string {
		t.Helper()
		out.Reset()
		a.clock = func() time.Time { return now }
		if err := a.keys([]string{"alice"}); err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
			if f := strings.Fields(l); len(f) > 1 {
				ids = append(ids, f[1])
			}
		}
		return strings.Join(ids, ",")
	}

	// No settings file: built-in 7d for everything without max_stale.
	// UNMAPPED's pair is not in the readable mapping file, so it is never
	// served, even though it is fresh under the global limit.
	if got := served(synced.Add(time.Hour - time.Second)); got != "SHORT,GLOBAL,NEVER,LEGACY" {
		t.Errorf("before 1h = %s", got)
	}
	if got := served(synced.Add(time.Hour)); got != "GLOBAL,NEVER,LEGACY" {
		t.Errorf("at 1h = %s", got)
	}
	if got := served(synced.Add(7 * 24 * time.Hour)); got != "NEVER,LEGACY" {
		t.Errorf("at 7d = %s", got)
	}
	// The global setting applies at login without a sync.
	if err := os.WriteFile(settings, []byte("max_stale = 2h\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := served(synced.Add(2 * time.Hour)); got != "NEVER,LEGACY" {
		t.Errorf("at 2h with global 2h = %s", got)
	}
	// Missing config files fall back to the built-in default, not "off".
	a.paths.ConfigFile = filepath.Join(dir, "missing")
	a.paths.SettingsFile = filepath.Join(dir, "missing.conf")
	if got := served(synced.Add(7 * 24 * time.Hour)); got != "LEGACY" {
		t.Errorf("without config at 7d = %s", got)
	}
}

func TestAddArgsMaxStale(t *testing.T) {
	a := &app{clock: time.Now}
	for args, want := range map[string]config.MaxStale{
		"ubuntu octocat --max-stale 24h":                               config.MaxStale(24 * time.Hour),
		"ubuntu octocat --max-stale=off":                               config.MaxStaleOff,
		"--max-stale 7d ubuntu octocat":                                config.MaxStale(7 * 24 * time.Hour),
		"ubuntu octocat":                                               0,
		"ubuntu octocat --expires 2999-01-01T00:00:00Z --max-stale 1h": config.MaxStale(time.Hour),
	} {
		m, err := a.addArgs(strings.Fields(args))
		if err != nil || m.MaxStale != want {
			t.Errorf("addArgs(%q) = %+v, %v; want max_stale %v", args, m, err, want)
		}
	}
	for _, args := range []string{
		"ubuntu octocat --max-stale",
		"ubuntu octocat --max-stale 0",
		"ubuntu octocat --max-stale soon",
		"ubuntu octocat --max-stale -1h",
		"ubuntu octocat --max-stale 1h --max-stale 2h",
	} {
		var ue usageError
		if _, err := a.addArgs(strings.Fields(args)); !errors.As(err, &ue) {
			t.Errorf("addArgs(%q) err = %v, want usage error", args, err)
		}
	}
}

func TestListShowsMaxStale(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "users")
	cacheDir := filepath.Join(dir, "keys")
	if err := os.WriteFile(cfg, []byte("alice fresh\nalice stale max_stale=1h\nalice old\nalice none max_stale=off\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, "alice"), []byte(
		"ssh-ed25519 A synced=2025-06-30T12:00:00Z github:fresh\n"+
			"ssh-ed25519 B synced=2025-06-30T12:00:00Z github:stale\n"+
			"ssh-ed25519 C github:old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	a := &app{
		paths:  setup.Paths{ConfigFile: cfg, CacheDir: cacheDir},
		stdout: &out,
		clock:  func() time.Time { return time.Date(2025, 6, 30, 15, 0, 0, 0, time.UTC) },
	}
	if err := a.list(nil); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(out.String(), "\n")
	for i, want := range []string{
		"MAX STALE",
		"7d (default)  2025-06-30T12:00:00Z (max_stale cutoff 2025-07-07T12:00:00Z)",
		"1h            2025-06-30T12:00:00Z (stale, not served)",
		"7d (default)  unknown",
		"off           -",
	} {
		if !strings.Contains(lines[i], want) {
			t.Errorf("list line %d = %q, want it to contain %q", i, lines[i], want)
		}
	}
}

// With no keys cached for a mapping (none on GitHub, or removed), list takes
// LAST SYNC from the sync state that 'gh-sks status' reads.
func TestListFallsBackToSyncState(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "users")
	cacheDir := filepath.Join(dir, "keys")
	stateFile := filepath.Join(dir, "status.json")
	if err := os.WriteFile(cfg, []byte("alice nokeys\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		t.Fatal(err)
	}
	last := time.Date(2025, 6, 30, 14, 0, 0, 0, time.UTC)
	st := &syncstate.State{Users: map[string]*syncstate.User{"nokeys": {Result: syncstate.ResultNoKeys, LastAttempt: last, LastSuccess: &last}}}
	if err := syncstate.Save(stateFile, st, -1, -1); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	a := &app{
		paths:  setup.Paths{ConfigFile: cfg, CacheDir: cacheDir, StateFile: stateFile},
		stdout: &out,
		clock:  func() time.Time { return time.Date(2025, 6, 30, 15, 0, 0, 0, time.UTC) },
	}
	if err := a.list(nil); err != nil {
		t.Fatal(err)
	}
	if want := "2025-06-30T14:00:00Z (no keys cached)"; !strings.Contains(out.String(), want) {
		t.Errorf("list = %q, want it to contain %q", out.String(), want)
	}
}

func TestWhoAndLogins(t *testing.T) {
	const (
		keyA = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
		fpA  = "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"
		fpB  = "SHA256:zQSJxsyEhrjo2UYA+n0VhUcmRDdpWLZB4S/ROTxMB78"
	)
	dir := t.TempDir()
	cacheDir := filepath.Join(dir, "keys")
	hist := filepath.Join(dir, "fingerprints")
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, "deploy"), []byte(keyA+" github:contractor expires=2030-01-01T00:00:00Z\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hist, []byte(fpB+" deploy former - 2026-12-08T14:00:00Z closed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	var journalArgs []string
	a := &app{
		paths:  setup.Paths{CacheDir: cacheDir, HistoryFile: hist},
		stdout: &out,
		stderr: &errBuf,
		log:    slog.New(slog.NewTextHandler(&errBuf, nil)),
		clock:  func() time.Time { return time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC) },
		journal: func(_ context.Context, w io.Writer, _ string, args ...string) ([]byte, error) {
			journalArgs = args
			msg := func(ts, m string) string {
				return `{"__REALTIME_TIMESTAMP":"` + ts + `","_UID":"0","MESSAGE":"` + m + `"}` + "\n"
			}
			_, err := io.WriteString(w, msg("1796738531000000", "Accepted publickey for deploy from 203.0.113.7 port 51234 ssh2: ED25519 "+fpA)+
				msg("1796738600000000", "Accepted publickey for deploy from 203.0.113.8 port 1 ssh2: ED25519 "+fpB)+
				msg("1796738700000000", "Accepted publickey for ubuntu from 203.0.113.9 port 2 ssh2: RSA SHA256:"+strings.Repeat("A", 43)))
			return nil, err
		},
	}

	for _, fp := range []string{fpA, strings.TrimPrefix(fpA, "SHA256:")} {
		out.Reset()
		if err := a.who(context.Background(), []string{fp}); err != nil {
			t.Fatalf("who(%s) = %v", fp, err)
		}
		if got := out.String(); !strings.Contains(got, "deploy") || !strings.Contains(got, "contractor") || !strings.Contains(got, "active until 2030-01-01T00:00:00Z") {
			t.Errorf("who(%s) output = %q", fp, got)
		}
	}
	out.Reset()
	if err := a.who(context.Background(), []string{fpB}); err != nil || !strings.Contains(out.String(), "removed (last synced 2026-12-08T14:00:00Z)") {
		t.Errorf("who(history) = %v, %q", err, out.String())
	}

	// No match exits 1; a malformed fingerprint is a usage error (exit 2).
	ctx := context.Background()
	if code := run(ctx, []string{"who", "SHA256:" + strings.Repeat("B", 43)}, &out, &errBuf); code != 1 {
		t.Errorf("who(unknown) exit = %d, want 1", code)
	}
	if code := run(ctx, []string{"who", "nope"}, &out, &errBuf); code != 2 {
		t.Errorf("who(malformed) exit = %d, want 2", code)
	}

	out.Reset()
	if err := a.logins(ctx, []string{"--since", "-1h"}); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(journalArgs, "--since=-1h") {
		t.Errorf("journal args = %q", journalArgs)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("logins output:\n%s", out.String())
	}
	for i, want := range [][]string{
		{"2026-12-08T14:02:11Z", "deploy", "contractor", "203.0.113.7"},
		{"deploy", "former (removed, uncertain)", "203.0.113.8"}, // after its last sync
		{"ubuntu", "unknown", "203.0.113.9"},
	} {
		for _, w := range want {
			if !strings.Contains(lines[i+1], w) {
				t.Errorf("logins line %d = %q, missing %q", i+1, lines[i+1], w)
			}
		}
	}
	if err := a.logins(ctx, []string{"extra"}); err == nil {
		t.Error("logins(extra) succeeded")
	}
}

func TestCheck(t *testing.T) {
	dir := t.TempDir()
	clean := filepath.Join(dir, "clean")
	warn := filepath.Join(dir, "warn")
	bad := filepath.Join(dir, "bad")
	for path, data := range map[string]string{
		clean: "alice octocat\n",
		warn:  "alice octocat\nalice octocat\n",
		bad:   "alice octocat\nalice\n",
	} {
		if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	tests := []struct {
		args    []string
		stdin   string
		code    int
		out     string
		errText string
	}{
		{args: []string{"--no-local", clean}, code: 0},
		{args: []string{"--no-local", warn}, code: 0, out: warn + ":2: warning: alice octocat is already mapped on line 1\n"},
		{args: []string{"--no-local", "--strict", warn}, code: 1, out: warn + ":2: warning: alice octocat is already mapped on line 1\n"},
		{args: []string{bad, "--no-local"}, code: 1, out: bad + ":2: error: expected <linux_user> <github_user> [key=value ...], got 1 field\n"},
		{args: []string{"--quiet", "--no-local", bad}, code: 1},
		{args: []string{"--no-local", "-"}, stdin: "root\n", code: 1, out: "<stdin>:1: error: expected <linux_user> <github_user> [key=value ...], got 1 field\n"},
		{args: []string{"--no-local"}, code: 0}, // default path is clean
		{args: []string{filepath.Join(dir, "missing")}, code: 2, errText: "no such file"},
		{args: []string{"-q", filepath.Join(dir, "missing")}, code: 2},
		{args: []string{"--bogus"}, code: 2, errText: "usage: gh-sks check"},
		{args: []string{clean, warn}, code: 2, errText: "usage: gh-sks check"},
		{args: []string{"-q", "--bogus"}, code: 2},
		// The parser's line limit applies to stdin too, so an endless
		// line fails instead of being buffered whole.
		{args: []string{"--no-local", "-"}, stdin: strings.Repeat("a", 1<<20), code: 2, errText: "token too long"},
	}
	for _, tc := range tests {
		var out, errBuf bytes.Buffer
		a := &app{
			paths:  setup.Paths{ConfigFile: clean},
			stdout: &out,
			stderr: &errBuf,
			stdin:  strings.NewReader(tc.stdin),
			log:    slog.New(slog.NewTextHandler(&errBuf, nil)),
		}
		code := exitCode(a, a.check(context.Background(), tc.args))
		if code != tc.code || out.String() != tc.out || !strings.Contains(errBuf.String(), tc.errText) {
			t.Errorf("check %q = %d\nstdout %q\nstderr %q\nwant %d, %q, stderr containing %q", tc.args, code, out.String(), errBuf.String(), tc.code, tc.out, tc.errText)
		}
		if tc.errText == "" && errBuf.Len() != 0 {
			t.Errorf("check %q wrote to stderr: %q", tc.args, errBuf.String())
		}
	}
}

// 'remove' must only claim the config is missing when it is; a missing
// state directory (and so cache lock) must be reported as itself.
func TestRemoveReportsMissingStateDirNotConfig(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "github_authorized_users")
	if err := os.WriteFile(cfg, []byte("alice octocat\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	lock := filepath.Join(dir, "missing-state", "cache.lock")
	_, lockErr := os.Open(lock)
	if isNotExistAt(fmt.Errorf("opening lock file: %w", lockErr), cfg) {
		t.Error("missing lock dir reported as missing config")
	}
	_, cfgErr := os.Stat(filepath.Join(dir, "missing"))
	if !isNotExistAt(cfgErr, filepath.Join(dir, "missing")) {
		t.Error("missing config not recognised")
	}
	if isNotExistAt(errors.New("other"), cfg) {
		t.Error("unrelated error recognised as missing config")
	}
}

// A config file that fails part-way through must not have the values read
// before the failure honoured; login falls back to the built-in default.
func TestKeysDiscardsPartiallyReadConfig(t *testing.T) {
	dir := t.TempDir()
	cacheDir := filepath.Join(dir, "keys")
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// A line longer than bufio.Scanner's limit makes both loaders fail
	// after they have parsed the "off" before it.
	long := "# " + strings.Repeat("x", 70*1024) + "\n"
	cfg := filepath.Join(dir, "users")
	settings := filepath.Join(dir, "gh-sks.conf")
	if err := os.WriteFile(cfg, []byte("alice octocat max_stale=off\n"+long), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settings, []byte("max_stale = off\n"+long), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, "alice"), []byte("ssh-ed25519 A synced=2025-06-01T00:00:00Z github:octocat\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	a := &app{
		paths:  setup.Paths{ConfigFile: cfg, SettingsFile: settings, CacheDir: cacheDir},
		stdout: &out,
		clock:  func() time.Time { return time.Date(2025, 6, 30, 0, 0, 0, 0, time.UTC) },
	}
	if err := a.keys([]string{"alice"}); err != nil {
		t.Fatal(err)
	}
	if out.Len() != 0 {
		t.Errorf("keys = %q, want nothing (29 days old, past the 7d default)", out.String())
	}
}

func TestCheckStdinCancelled(t *testing.T) {
	r, w := io.Pipe() // never written: a read blocks until cancelled
	defer w.Close()
	ctx, cancel := context.WithCancel(context.Background())
	var out, errBuf bytes.Buffer
	a := &app{stdout: &out, stderr: &errBuf, stdin: r}
	done := make(chan int, 1)
	go func() { done <- exitCode(a, a.check(ctx, []string{"--no-local", "-"})) }()
	cancel()
	select {
	case code := <-done:
		if code != 2 || !strings.Contains(errBuf.String(), "context canceled") {
			t.Errorf("cancelled check = %d, stderr %q; want 2 and the reason", code, errBuf.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("check kept waiting on stdin after cancellation")
	}
}

// Once a stricter per-mapping limit has cut a key off, removing or breaking
// that mapping must not let the key back in under the looser global limit.
func TestKeysWithholdsKeysOfRemovedMappings(t *testing.T) {
	dir := t.TempDir()
	cacheDir := filepath.Join(dir, "keys")
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "users")
	if err := os.WriteFile(filepath.Join(cacheDir, "alice"), []byte("ssh-ed25519 A synced=2025-06-30T12:00:00Z github:octocat\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	a := &app{
		paths:  setup.Paths{ConfigFile: cfg, CacheDir: cacheDir},
		stdout: &out,
		clock:  func() time.Time { return time.Date(2025, 6, 30, 14, 0, 0, 0, time.UTC) },
	}
	for _, tc := range []struct{ config, want string }{
		{"alice octocat max_stale=1h\n", ""},                 // two hours old: cut off
		{"# mapping removed by hand\n", ""},                  // must not revert to 7d
		{"alice octocat max_stale=soon\n", ""},               // malformed line grants nothing
		{"alice octocat expires=2025-06-30T13:00:00Z\n", ""}, // expired grant
		{"alice octocat\n", "ssh-ed25519 A synced=2025-06-30T12:00:00Z github:octocat\n"},
	} {
		if err := os.WriteFile(cfg, []byte(tc.config), 0o644); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		if err := a.keys([]string{"alice"}); err != nil {
			t.Fatal(err)
		}
		if out.String() != tc.want {
			t.Errorf("config %q: keys = %q, want %q", tc.config, out.String(), tc.want)
		}
	}
}

// who reports a cached key as active only if a login would accept it.
func TestWhoAppliesLoginPolicy(t *testing.T) {
	const (
		keyA = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
		fpA  = "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"
	)
	dir := t.TempDir()
	cacheDir := filepath.Join(dir, "keys")
	cfg := filepath.Join(dir, "users")
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, "deploy"), []byte(keyA+" synced=2026-12-08T10:00:00Z github:contractor\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	a := &app{
		paths:  setup.Paths{CacheDir: cacheDir, ConfigFile: cfg},
		stdout: &out,
		stderr: &errBuf,
		log:    slog.New(slog.NewTextHandler(&errBuf, nil)),
		clock:  func() time.Time { return time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC) },
	}
	for _, tc := range []struct{ config, want string }{
		{"deploy contractor\n", "active"},
		{"deploy contractor max_stale=1h\n", "not served (not synced since 2026-12-08T10:00:00Z, max_stale 1h)"},
		{"# removed\n", "not served (no current mapping)"},
	} {
		if err := os.WriteFile(cfg, []byte(tc.config), 0o644); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		if err := a.who(context.Background(), []string{fpA}); err != nil {
			t.Fatal(err)
		}
		line := strings.Split(strings.TrimSpace(out.String()), "\n")[1]
		if !strings.HasSuffix(line, tc.want) {
			t.Errorf("config %q: who = %q, want status %q", tc.config, line, tc.want)
		}
	}
}

// logins attributes a login to a cached key only while logins accept it: a
// key kept past its max_stale is owned only up to the last sync that saw it
// served, and is marked as no longer served.
func TestLoginsDoNotTreatStaleKeysAsHeld(t *testing.T) {
	const (
		keyA = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
		fpA  = "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"
	)
	dir := t.TempDir()
	cacheDir := filepath.Join(dir, "keys")
	cfg := filepath.Join(dir, "users")
	hist := filepath.Join(dir, "fingerprints")
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for path, data := range map[string]string{
		filepath.Join(cacheDir, "deploy"): keyA + " synced=2026-12-08T10:00:00Z github:stale\n" + keyA + " synced=2026-12-08T11:55:00Z github:fresh\n",
		cfg:                               "deploy stale max_stale=1h\ndeploy fresh\n",
		hist:                              fpA + " deploy stale 2026-12-08T09:00:00Z 2026-12-08T10:00:00Z open\n" + fpA + " deploy fresh 2026-12-08T09:00:00Z 2026-12-08T11:55:00Z open\n",
	} {
		if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	at := func(ts string) string {
		tm, _ := time.Parse(time.RFC3339, ts)
		return strconv.FormatInt(tm.UnixMicro(), 10)
	}
	var out, errBuf bytes.Buffer
	a := &app{
		paths:  setup.Paths{CacheDir: cacheDir, ConfigFile: cfg, HistoryFile: hist},
		stdout: &out,
		stderr: &errBuf,
		log:    slog.New(slog.NewTextHandler(&errBuf, nil)),
		clock:  func() time.Time { return time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC) },
		journal: func(_ context.Context, w io.Writer, _ string, _ ...string) ([]byte, error) {
			msg := func(ts string) string {
				return `{"__REALTIME_TIMESTAMP":"` + at(ts) + `","_UID":"0","MESSAGE":"Accepted publickey for deploy from 203.0.113.7 port 1 ssh2: ED25519 ` + fpA + `"}` + "\n"
			}
			_, err := io.WriteString(w, msg("2026-12-08T09:30:00Z")+msg("2026-12-08T11:58:00Z"))
			return nil, err
		},
	}
	if err := a.logins(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 || !strings.Contains(lines[1], "fresh,stale (not served)") || !strings.Contains(lines[2], "  fresh  ") {
		t.Errorf("logins =\n%s", out.String())
	}
}

func TestAddArgsFrom(t *testing.T) {
	now := time.Date(2025, 6, 30, 15, 0, 0, 0, time.UTC)
	a := &app{clock: func() time.Time { return now }}
	exp := time.Date(2025, 7, 1, 0, 0, 0, 0, time.UTC)
	for _, args := range [][]string{
		{"deploy", "contractor", "--from", "203.0.113.7,10.8.0.0/16", "--expires", "2025-07-01T00:00:00Z"},
		{"--from=10.8.0.0/16,203.0.113.7/32", "deploy", "contractor", "--expires=2025-07-01T00:00:00Z"},
		{"deploy", "--expires", "2025-07-01T00:00:00Z", "contractor", "-from", "10.8.0.0/16,203.0.113.7"},
	} {
		m, err := a.addArgs(args)
		if err != nil || m.String() != "deploy contractor expires=2025-07-01T00:00:00Z from=10.8.0.0/16,203.0.113.7" || !m.Expires.Equal(exp) {
			t.Errorf("addArgs(%q) = %+v, %v", args, m, err)
		}
	}
	if m, err := a.addArgs([]string{"deploy", "contractor", "--from", "2001:db8::/32"}); err != nil || m.From != "2001:db8::/32" || !m.Expires.IsZero() {
		t.Errorf("addArgs IPv6 = %+v, %v", m, err)
	}
	if m, err := a.addArgs([]string{"deploy", "contractor"}); err != nil || m.From != "" {
		t.Errorf("addArgs without from = %+v, %v", m, err)
	}
	for _, args := range [][]string{
		{"deploy", "contractor", "--from"},
		{"deploy", "contractor", "--from", ""},
		{"deploy", "contractor", "--from="},
		{"deploy", "contractor", "--from", "bastion.example.com"},
		{"deploy", "contractor", "--from", "10.8.*"},
		{"deploy", "contractor", "--from", "!10.8.0.0/16"},
		{"deploy", "contractor", "--from", "10.8.0.1/16"},
		{"deploy", "contractor", "--from", "10.8.0.0/16", "--from", "203.0.113.7"},
		{"deploy", "--from", "10.8.0.0/16"},
		{"deploy", "contractor", "---from", "10.8.0.0/16"},
	} {
		var ue usageError
		if _, err := a.addArgs(args); !errors.As(err, &ue) {
			t.Errorf("addArgs(%q) err = %v, want usage error", args, err)
		}
	}
}

func TestListShowsFrom(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "users")
	if err := os.WriteFile(cfg, []byte("alice octocat\ndeploy contractor expires=2025-07-01T00:00:00Z from=10.8.0.0/16,203.0.113.7\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	a := &app{
		paths:  setup.Paths{ConfigFile: cfg},
		stdout: &out,
		clock:  func() time.Time { return time.Date(2025, 6, 30, 15, 0, 0, 0, time.UTC) },
	}
	if err := a.list(nil); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"FROM", "never                 any                      7d", "2025-07-01T00:00:00Z  10.8.0.0/16,203.0.113.7  7d"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("list output missing %q:\n%s", want, out.String())
		}
	}
}

func TestKeysPrintsFromOption(t *testing.T) {
	dir := t.TempDir()
	cacheDir := filepath.Join(dir, "keys")
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cached := "ssh-ed25519 PERM github:octocat\n" +
		`from="10.8.0.0/16,203.0.113.7" ssh-ed25519 VPN github:contractor expires=2025-07-01T00:00:00Z` + "\n" +
		`from="2001:db8::/32" ssh-ed25519 V6 github:ops` + "\n"
	if err := os.WriteFile(filepath.Join(cacheDir, "deploy"), []byte(cached), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	a := &app{
		paths:  setup.Paths{ConfigFile: filepath.Join(dir, "missing"), CacheDir: cacheDir},
		stdout: &out,
		stderr: &errBuf,
		log:    slog.New(slog.NewTextHandler(&errBuf, nil)),
		clock:  func() time.Time { return time.Date(2025, 6, 30, 15, 0, 0, 0, time.UTC) },
	}
	if err := a.keys([]string{"deploy"}); err != nil {
		t.Fatal(err)
	}
	if out.String() != cached {
		t.Errorf("keys = %q, want %q", out.String(), cached)
	}
}

// list warns when it cannot read the settings, since the service account may
// still apply a configured limit that list cannot show.
func TestListWarnsWhenSettingsUnreadable(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "users")
	if err := os.WriteFile(cfg, []byte("alice octocat\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	a := &app{
		paths:  setup.Paths{ConfigFile: cfg, SettingsFile: dir}, // a directory cannot be read as a file
		stdout: &out,
		stderr: &errBuf,
		clock:  func() time.Time { return time.Date(2025, 6, 30, 15, 0, 0, 0, time.UTC) },
	}
	if err := a.list(nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(errBuf.String(), "built-in default") || !strings.Contains(out.String(), "7d (default)") {
		t.Errorf("stderr = %q, stdout = %q; want a warning and the default shown", errBuf.String(), out.String())
	}
}
