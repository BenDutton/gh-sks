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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BenDutton/gh-sks/internal/setup"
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
	for _, want := range []string{"EXPIRES", "never", "2025-06-30T15:00:00Z (expired)", "2025-07-01T00:00:00Z\n"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("list output missing %q:\n%s", want, out.String())
		}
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
