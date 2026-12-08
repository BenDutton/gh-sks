package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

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

func TestStatusRejectsArguments(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run(context.Background(), []string{"status", "extra"}, &out, &errBuf); code != 2 {
		t.Errorf("status extra exit = %d, want 2", code)
	}
}
