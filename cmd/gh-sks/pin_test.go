package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BenDutton/gh-sks/internal/config"
	"github.com/BenDutton/gh-sks/internal/github"
	"github.com/BenDutton/gh-sks/internal/keycache"
	"github.com/BenDutton/gh-sks/internal/keysync"
	"github.com/BenDutton/gh-sks/internal/setup"
)

type fakeLookup map[string]any // int64 or error

func (f fakeLookup) LookupUser(_ context.Context, name, _ string) (github.UserLookup, error) {
	switch v := f[name].(type) {
	case int64:
		return github.UserLookup{User: github.User{Login: name, ID: v}}, nil
	case error:
		return github.UserLookup{}, v
	}
	return github.UserLookup{}, github.ErrNotFound
}

func pinApp(t *testing.T, cfg string, lookup fakeLookup) (*app, string, *bytes.Buffer) {
	t.Helper()
	geteuid = func() int { return 0 }
	t.Cleanup(func() { geteuid = os.Geteuid })
	path := filepath.Join(t.TempDir(), "users")
	if cfg != "" {
		if err := os.WriteFile(path, []byte(cfg), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	return &app{
		paths:  setup.Paths{ConfigFile: path},
		stdout: &out,
		stderr: &out,
		log:    slog.New(slog.NewTextHandler(&out, nil)),
		github: lookup,
	}, path, &out
}

func TestAddPinsID(t *testing.T) {
	a, path, _ := pinApp(t, "", fakeLookup{"octocat": int64(583231)})
	if err := a.add(context.Background(), []string{"root", "OctoCat"}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "root octocat id=583231\n" {
		t.Errorf("config = %q", b)
	}
}

func TestAddRefusesSilentRepin(t *testing.T) {
	// The name changed hands since the mapping was pinned. Re-running add
	// to extend the expiration must not grant the new account access.
	cfg := "root octocat id=1 expires=2999-01-01T00:00:00Z\n"
	a, path, _ := pinApp(t, cfg, fakeLookup{"octocat": int64(666)})
	err := a.add(context.Background(), []string{"root", "octocat", "--expires", "2999-06-01T00:00:00Z"})
	if err == nil || !strings.Contains(err.Error(), "sudo gh-sks add --repin root octocat --expires 2999-06-01T00:00:00Z") {
		t.Errorf("add = %v, want refusal naming the --repin command", err)
	}
	if b, _ := os.ReadFile(path); string(b) != cfg {
		t.Errorf("config changed: %q", b)
	}
	if err := a.add(context.Background(), []string{"--repin", "root", "octocat"}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "root octocat id=666\n" {
		t.Errorf("config after --repin = %q", b)
	}
}

func TestAddFailsWithoutID(t *testing.T) {
	for name, err := range map[string]error{
		"limited": github.ErrRateLimited,
		"offline": errors.New("dial tcp: no route to host"),
		"ghost":   nil, // not found
	} {
		lookup := fakeLookup{}
		if err != nil {
			lookup[name] = err
		}
		a, path, _ := pinApp(t, "", lookup)
		if err := a.add(context.Background(), []string{"root", name}); err == nil {
			t.Errorf("add %s = nil, want error", name)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("add %s wrote the config", name)
		}
	}
}

func TestPinAll(t *testing.T) {
	cfg := "# c\nalice octocat\nbob octocat expires=2999-01-01T00:00:00Z\ncarol defunkt id=7\ndave flaky\n"
	a, path, _ := pinApp(t, cfg, fakeLookup{"octocat": int64(1), "defunkt": int64(2), "flaky": errors.New("timeout")})
	if err := a.pin(context.Background(), []string{"--all"}); err == nil {
		t.Error("pin --all = nil, want error for flaky")
	}
	want := "# c\nalice octocat id=1\nbob octocat id=1 expires=2999-01-01T00:00:00Z\ncarol defunkt id=7\ndave flaky\n"
	if b, _ := os.ReadFile(path); string(b) != want {
		t.Errorf("config =\n%s\nwant\n%s", b, want)
	}
}

func TestPinOne(t *testing.T) {
	a, path, _ := pinApp(t, "alice octocat\nbob octocat\n", fakeLookup{"octocat": int64(1)})
	if err := a.pin(context.Background(), []string{"bob", "octocat"}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "alice octocat\nbob octocat id=1\n" {
		t.Errorf("config = %q", b)
	}
	if err := a.pin(context.Background(), []string{"nobody", "octocat"}); err == nil {
		t.Error("pin of a missing mapping = nil, want error")
	}
	var ue usageError
	if err := a.pin(context.Background(), nil); !errors.As(err, &ue) {
		t.Errorf("pin with no args = %v, want usage error", err)
	}
}

func TestListShowsID(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "users")
	if err := os.WriteFile(cfg, []byte("alice octocat id=583231\nbob defunkt\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	a := &app{paths: setup.Paths{ConfigFile: cfg}, stdout: &out}
	if err := a.list(nil); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"GITHUB ID", "583231", "unpinned"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("list output missing %q:\n%s", want, out.String())
		}
	}
}

func TestPinReportsDuplicateConflict(t *testing.T) {
	cfg := "root octocat id=1\nroot octocat\n"
	a, path, out := pinApp(t, cfg, fakeLookup{"octocat": int64(2)})
	err := a.pin(context.Background(), []string{"--all"})
	var pce *config.PinChangedError
	if !errors.As(err, &pce) {
		t.Errorf("pin --all = %v, want a PinChangedError", err)
	}
	if strings.Contains(out.String(), "Pinned mapping") {
		t.Errorf("reported a pin that was not written:\n%s", out)
	}
	if b, _ := os.ReadFile(path); string(b) != cfg {
		t.Errorf("config changed: %q", b)
	}
}

func TestPinConflictHintKeepsPermanentGrant(t *testing.T) {
	cfg := "root octocat id=1\nroot octocat expires=2999-01-01T00:00:00Z\n"
	a, _, out := pinApp(t, cfg, fakeLookup{"octocat": int64(2)})
	_ = a.pin(context.Background(), []string{"--all"})
	if !strings.Contains(out.String(), "sudo gh-sks add --repin root octocat\"") {
		t.Errorf("hint should keep the pair permanent:\n%s", out)
	}
}

type countingLookup struct {
	fakeLookup
	calls *[]string
}

func (c countingLookup) LookupUser(ctx context.Context, name, etag string) (github.UserLookup, error) {
	*c.calls = append(*c.calls, name)
	return c.fakeLookup.LookupUser(ctx, name, etag)
}

func TestPinAllStopsOnNetworkFailure(t *testing.T) {
	down := &url.Error{Op: "Get", URL: "https://api.github.com/users/aaa", Err: errors.New("connection refused")}
	var calls []string
	a, path, out := pinApp(t, "a aaa\nb bbb\nc ccc\n", nil)
	a.github = countingLookup{fakeLookup{"aaa": down, "bbb": int64(2), "ccc": int64(3)}, &calls}
	if err := a.pin(context.Background(), []string{"--all"}); err == nil {
		t.Error("pin = nil, want the failure reported")
	}
	// Lookups run in random order; none may follow the network failure.
	if len(calls) == 0 || calls[len(calls)-1] != "aaa" {
		t.Errorf("lookups = %q, want to stop after the network failure", calls)
	}
	if !strings.Contains(out.String(), "pin --all' again later") {
		t.Errorf("no retry hint:\n%s", out)
	}
	if b, _ := os.ReadFile(path); strings.Contains(string(b), "a aaa id=") {
		t.Errorf("config = %q, want aaa unpinned", b)
	}
}

func TestPinAllContinuesAfterNotFound(t *testing.T) {
	a, path, _ := pinApp(t, "a gone1\nb gone2\nc gone3\nd ddd\n", fakeLookup{"ddd": int64(4)})
	_ = a.pin(context.Background(), []string{"--all"})
	if b, _ := os.ReadFile(path); !strings.Contains(string(b), "d ddd id=4") {
		t.Errorf("config = %q, want ddd pinned despite 404s", b)
	}
}

func TestPinAllReachesLaterNamesDespiteFailures(t *testing.T) {
	// Three names always fail with a response error. Repeated runs must
	// still pin the name listed after them.
	bad := errors.New("502 bad gateway")
	cfg := "a bad1\nb bad2\nc bad3\nd good\n"
	lookup := fakeLookup{"bad1": bad, "bad2": bad, "bad3": bad, "good": int64(4)}
	a, path, _ := pinApp(t, cfg, lookup)
	for i := 0; i < 50; i++ {
		_ = a.pin(context.Background(), []string{"--all"})
		if b, _ := os.ReadFile(path); strings.Contains(string(b), "d good id=4") {
			return
		}
	}
	t.Error("good was never pinned")
}

func TestPinAlreadyPinnedHintKeepsPermanentGrant(t *testing.T) {
	cfg := "alice octocat id=1 expires=2999-01-01T00:00:00Z\nalice octocat id=1\n"
	a, _, out := pinApp(t, cfg, fakeLookup{})
	if err := a.pin(context.Background(), []string{"alice", "octocat"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "sudo gh-sks add --repin alice octocat\"") {
		t.Errorf("hint should keep the pair permanent:\n%s", out)
	}
}

func TestPinWaitsForCacheLock(t *testing.T) {
	// A sync holding the cache lock has re-read the config and is about to
	// commit; pin must not change the pin underneath it.
	a, path, _ := pinApp(t, "alice octocat\n", fakeLookup{"octocat": int64(1)})
	a.paths.CacheLock = filepath.Join(filepath.Dir(path), "cache.lock")
	unlock, err := keysync.LockCache(context.Background(), a.paths.CacheLock, -1, -1)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- a.pin(context.Background(), []string{"--all"}) }()
	time.Sleep(300 * time.Millisecond)
	if b, _ := os.ReadFile(path); string(b) != "alice octocat\n" {
		t.Errorf("config changed while sync held the lock: %q", b)
	}
	unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "alice octocat id=1\n" {
		t.Errorf("config = %q", b)
	}
}

func TestAddRepinClearsStoredCheck(t *testing.T) {
	// A recent check rejected account 1; the admin confirms account 1 with
	// --repin, which leaves the pin value unchanged. The stored rejection
	// must not be reused by the next sync.
	a, path, _ := pinApp(t, "root octocat id=1\n", fakeLookup{"octocat": int64(1)})
	a.paths.StateDir = filepath.Dir(path)
	ids := filepath.Join(a.paths.StateDir, "github_ids.json")
	if err := os.WriteFile(ids, []byte(`{"users":{"octocat":{"id":2,"checked":"2999-01-01T00:00:00Z","pins":[1]},"other":{"id":3,"checked":"2999-01-01T00:00:00Z"}}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := a.add(context.Background(), []string{"--repin", "root", "octocat"}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(ids)
	if strings.Contains(string(b), `"octocat"`) || !strings.Contains(string(b), `"other"`) {
		t.Errorf("state = %s, want octocat's check dropped", b)
	}
}

func TestAddRepinRevokesPreviousAccountKeys(t *testing.T) {
	// The pair was pinned to account 1 but its cached key is still
	// untagged (no successful sync since pinning). Repinning to account 2
	// must revoke it now, not leave it to a sync that may keep failing.
	a, path, _ := pinApp(t, "root octocat id=1\n", fakeLookup{"octocat": int64(2)})
	a.paths.CacheDir = filepath.Join(filepath.Dir(path), "keys")
	cache := keycache.Cache{Dir: a.paths.CacheDir, UID: -1, GID: -1}
	if _, err := cache.Write("root", []string{
		"ssh-ed25519 OLD github:octocat",
		"ssh-ed25519 OLDTAGGED github:octocat id=1",
		"ssh-ed25519 NEW github:octocat id=2",
		"ssh-rsa OTHER github:defunkt",
	}); err != nil {
		t.Fatal(err)
	}
	if err := a.add(context.Background(), []string{"--repin", "root", "octocat"}); err != nil {
		t.Fatal(err)
	}
	b, err := cache.Read("root")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(b), "ssh-ed25519 NEW github:octocat id=2\nssh-rsa OTHER github:defunkt\n"; got != want {
		t.Errorf("cache = %q, want %q", got, want)
	}
}
