package keysync

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/BenDutton/gh-sks/internal/github"
	"github.com/BenDutton/gh-sks/internal/keycache"
	"github.com/BenDutton/gh-sks/internal/syncstate"
)

type fakeFetcher map[string]any // []string or error

func (f fakeFetcher) Keys(_ context.Context, user string) ([]string, error) {
	switch v := f[user].(type) {
	case []string:
		return v, nil
	case error:
		return nil, v
	}
	return nil, github.ErrNotFound
}

func setup(t *testing.T, config string) (Options, keycache.Cache) {
	t.Helper()
	dir := t.TempDir()
	cfg := filepath.Join(dir, "users")
	if err := os.WriteFile(cfg, []byte(config), 0o644); err != nil {
		t.Fatal(err)
	}
	cache := keycache.Cache{Dir: filepath.Join(dir, "keys"), UID: -1, GID: -1}
	return Options{
		ConfigPath: cfg,
		Cache:      cache,
		LockPath:   filepath.Join(dir, "sync.lock"),
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		Out:        io.Discard,
	}, cache
}

func read(t *testing.T, c keycache.Cache, user string) string {
	t.Helper()
	b, err := c.Read(user)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRun(t *testing.T) {
	opts, cache := setup(t, "alice octocat\nalice OctoCat\nalice defunkt\nbob flaky\ncarol ghost\n")
	for user, keys := range map[string][]string{
		"bob":   {"ssh-rsa OLD github:flaky"},
		"carol": {"ssh-rsa REVOKED github:ghost"},
		"dave":  {"ssh-rsa UNMAPPED github:x"},
	} {
		if _, err := cache.Write(user, keys); err != nil {
			t.Fatal(err)
		}
	}
	opts.Fetcher = fakeFetcher{
		"octocat": []string{"ssh-ed25519 A"},
		"defunkt": []string{"ssh-rsa B"},
		"flaky":   errors.New("timeout"),
	}

	if err := Run(context.Background(), opts); err == nil {
		t.Fatal("Run = nil, want transient fetch error")
	}

	if got, want := read(t, cache, "alice"), "ssh-ed25519 A github:octocat\nssh-rsa B github:defunkt\n"; got != want {
		t.Errorf("alice = %q, want %q", got, want)
	}
	if got, want := read(t, cache, "bob"), "ssh-rsa OLD github:flaky\n"; got != want {
		t.Errorf("bob (transient failure) = %q, want preserved %q", got, want)
	}
	if got := read(t, cache, "carol"); got != "" {
		t.Errorf("carol (404) = %q, want removed", got)
	}
	if got := read(t, cache, "dave"); got != "" {
		t.Errorf("dave (unmapped) = %q, want removed", got)
	}
}

func TestRunRevokesRemovedMappingOnFetchFailure(t *testing.T) {
	opts, cache := setup(t, "alice good\nalice flaky\nbob flaky\n")
	for user, keys := range map[string][]string{
		"alice": {
			"ssh-ed25519 OLD github:olduser",
			"ssh-ed25519 GOOD_OLD github:good",
			"ssh-rsa FLAKY_CACHED github:flaky",
		},
		"bob": {
			"ssh-ed25519 OLD github:olduser",
		},
	} {
		if _, err := cache.Write(user, keys); err != nil {
			t.Fatal(err)
		}
	}
	opts.Fetcher = fakeFetcher{
		"good":  []string{"ssh-ed25519 GOOD_NEW"},
		"flaky": errors.New("timeout"),
	}

	if err := Run(context.Background(), opts); err == nil {
		t.Fatal("Run = nil, want transient fetch error")
	}

	wantAlice := "ssh-ed25519 GOOD_NEW github:good\nssh-rsa FLAKY_CACHED github:flaky\n"
	if got := read(t, cache, "alice"); got != wantAlice {
		t.Errorf("alice = %q, want %q", got, wantAlice)
	}
	if got := read(t, cache, "bob"); got != "" {
		t.Errorf("bob = %q, want removed when only cached key was from removed mapping", got)
	}
}

func TestRunDryRunWritesNothing(t *testing.T) {
	opts, cache := setup(t, "alice octocat\n")
	if _, err := cache.Write("dave", []string{"k"}); err != nil {
		t.Fatal(err)
	}
	opts.DryRun = true
	opts.Fetcher = fakeFetcher{"octocat": []string{"ssh-ed25519 A"}}

	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if got := read(t, cache, "alice"); got != "" {
		t.Errorf("alice = %q, want nothing written", got)
	}
	if got := read(t, cache, "dave"); got != "k\n" {
		t.Errorf("dave = %q, want untouched", got)
	}
}

func TestRunMissingConfigLeavesCache(t *testing.T) {
	opts, cache := setup(t, "")
	os.Remove(opts.ConfigPath)
	if _, err := cache.Write("alice", []string{"k"}); err != nil {
		t.Fatal(err)
	}
	opts.Fetcher = fakeFetcher{}
	if err := Run(context.Background(), opts); err == nil {
		t.Fatal("expected error for missing config")
	}
	if got := read(t, cache, "alice"); got != "k\n" {
		t.Errorf("alice = %q, want untouched", got)
	}
}

func TestRunLocked(t *testing.T) {
	opts, _ := setup(t, "")
	unlock, err := acquireLock(opts.LockPath, -1, -1)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	opts.Fetcher = fakeFetcher{}
	if err := Run(context.Background(), opts); !errors.Is(err, ErrLocked) {
		t.Errorf("err = %v, want ErrLocked", err)
	}
}

func TestAcquireLockRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "sync.lock")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if unlock, err := acquireLock(link, -1, -1); err == nil {
		unlock()
		t.Fatal("acquireLock succeeded on symlink, want error")
	}
}

func TestRunRecordsFetchHistory(t *testing.T) {
	opts, cache := setup(t, "alice octocat\nbob flaky\ncarol ghost\n")
	opts.StatePath = filepath.Join(t.TempDir(), "status.json")
	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	now := t0
	opts.Now = func() time.Time { return now }

	opts.Fetcher = fakeFetcher{
		"octocat": []string{"ssh-ed25519 A"},
		"flaky":   []string{"ssh-rsa B"},
	}
	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}

	// Second run an hour later: flaky fails transiently and keeps its keys.
	now = t0.Add(time.Hour)
	opts.Fetcher = fakeFetcher{
		"octocat": []string{"ssh-ed25519 A"},
		"flaky":   errors.New("timeout"),
	}
	if err := Run(context.Background(), opts); err == nil {
		t.Fatal("Run = nil, want fetch error")
	}
	if got := read(t, cache, "bob"); got != "ssh-rsa B github:flaky\n" {
		t.Errorf("bob = %q, want preserved key", got)
	}

	st, err := syncstate.Load(opts.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	if st.LastRun == nil || !st.LastRun.Finished.Equal(now) || len(st.LastRun.Errors) != 1 {
		t.Errorf("LastRun = %+v, want finished at %v with 1 error", st.LastRun, now)
	}
	if st.LastSuccessfulRun == nil || !st.LastSuccessfulRun.Equal(t0) {
		t.Errorf("LastSuccessfulRun = %v, want %v", st.LastSuccessfulRun, t0)
	}
	if u := st.Users["octocat"]; u == nil || u.Result != syncstate.ResultOK || !u.LastSuccess.Equal(now) || u.Keys != 1 {
		t.Errorf("octocat = %+v, want ok at %v", u, now)
	}
	if u := st.Users["flaky"]; u == nil || u.Result != syncstate.ResultError || !u.LastSuccess.Equal(t0) || !u.LastAttempt.Equal(now) || u.Error != "timeout" {
		t.Errorf("flaky = %+v, want error with last success %v", u, t0)
	}
	if u := st.Users["ghost"]; u == nil || u.Result != syncstate.ResultNotFound || u.LastSuccess != nil {
		t.Errorf("ghost = %+v, want not_found with no success", u)
	}

	// Removing a mapping drops its history; dry runs record nothing.
	if err := os.WriteFile(opts.ConfigPath, []byte("alice octocat\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	now = t0.Add(2 * time.Hour)
	dry := opts
	dry.DryRun = true
	if err := Run(context.Background(), dry); err != nil {
		t.Fatal(err)
	}
	if st, _ := syncstate.Load(opts.StatePath); !st.LastRun.Finished.Equal(t0.Add(time.Hour)) {
		t.Errorf("dry run updated state: %+v", st.LastRun)
	}
	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	st, _ = syncstate.Load(opts.StatePath)
	if _, ok := st.Users["flaky"]; ok || len(st.Users) != 1 {
		t.Errorf("Users = %v, want only octocat", st.Users)
	}
	if st.LastSuccessfulRun == nil || !st.LastSuccessfulRun.Equal(now) {
		t.Errorf("LastSuccessfulRun = %v, want %v", st.LastSuccessfulRun, now)
	}
}

// clockFetcher advances a fake clock on every request so each GitHub user's
// fetch completes at a distinct time.
type clockFetcher struct {
	mu   sync.Mutex
	now  time.Time
	done map[string]time.Time
}

func (c *clockFetcher) Keys(_ context.Context, user string) ([]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(10 * time.Minute)
	c.done[user] = c.now
	return []string{"ssh-ed25519 " + user}, nil
}

func (c *clockFetcher) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func TestRunDatesEachFetchWhenItCompletes(t *testing.T) {
	opts, _ := setup(t, "alice octocat\nalice defunkt\nbob torvalds\n")
	opts.StatePath = filepath.Join(t.TempDir(), "status.json")
	opts.Concurrency = 1
	clock := &clockFetcher{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), done: map[string]time.Time{}}
	opts.Fetcher = clock
	opts.Now = clock.Now
	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	st, err := syncstate.Load(opts.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	if len(clock.done) != 3 {
		t.Fatalf("fetched %d users, want 3", len(clock.done))
	}
	for gh, want := range clock.done {
		u := st.Users[gh]
		if u == nil || !u.LastAttempt.Equal(want) || u.LastSuccess == nil || !u.LastSuccess.Equal(want) {
			t.Errorf("%s = %+v, want fetched at %v", gh, u, want)
		}
	}
}

// A FIFO planted at the lock path must be rejected, not block the open
// (which would also bypass waitLock's context deadline).
func TestLocksRejectFIFO(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.lock")
	if err := syscall.Mkfifo(path, 0o644); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 2)
	go func() {
		unlock, err := acquireLock(path, -1, -1)
		if err == nil {
			unlock()
		}
		done <- err
	}()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		unlock, err := waitLock(ctx, path, -1, -1)
		if err == nil {
			unlock()
		}
		done <- err
	}()
	for range 2 {
		select {
		case err := <-done:
			if err == nil {
				t.Error("lock on FIFO succeeded, want error")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("opening a FIFO lock path blocked")
		}
	}
}

func TestRunExpiringMappings(t *testing.T) {
	now := time.Date(2025, 6, 30, 15, 0, 0, 0, time.UTC)
	opts, cache := setup(t, "alice octocat expires=2025-06-30T15:00:00Z\n"+ // expires exactly now
		"alice defunkt\n"+ // unrelated mapping for the same Linux user
		"bob octocat expires=2025-07-01T00:00:00Z\n"+ // same GitHub user, still active
		"carol ghost expires=2025-06-01T00:00:00Z\n"+ // carol's only mapping, expired
		"dave temp expires=2025-07-01T00:00:00Z\n"+
		"dave temp expires=2025-08-01T00:00:00Z\n") // latest duplicate wins
	if _, err := cache.Write("carol", []string{"ssh-ed25519 OLD github:ghost"}); err != nil {
		t.Fatal(err)
	}
	opts.Now = func() time.Time { return now }
	fetched := map[string]int{}
	opts.Fetcher = countingFetcher{fakeFetcher{
		"octocat": []string{"ssh-ed25519 OCTO"},
		"defunkt": []string{"ssh-rsa DEF"},
		"ghost":   []string{"ssh-ed25519 GHOST"},
		"temp":    []string{"ssh-ed25519 TEMP"},
	}, &sync.Mutex{}, fetched}

	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if got, want := read(t, cache, "alice"), "ssh-rsa DEF github:defunkt\n"; got != want {
		t.Errorf("alice = %q, want %q", got, want)
	}
	if got, want := read(t, cache, "bob"), "ssh-ed25519 OCTO github:octocat expires=2025-07-01T00:00:00Z\n"; got != want {
		t.Errorf("bob = %q, want %q", got, want)
	}
	if got := read(t, cache, "carol"); got != "" {
		t.Errorf("carol = %q, want removed", got)
	}
	if got, want := read(t, cache, "dave"), "ssh-ed25519 TEMP github:temp expires=2025-08-01T00:00:00Z\n"; got != want {
		t.Errorf("dave = %q, want %q", got, want)
	}
	if fetched["ghost"] != 0 {
		t.Error("fetched keys for a GitHub user whose only grant expired")
	}
}

func TestRunExpiryAppliesDuringOutage(t *testing.T) {
	now := time.Date(2025, 6, 30, 15, 0, 0, 0, time.UTC)
	// alice's grant expires now; bob's expiration changed since the last sync.
	opts, cache := setup(t, "alice flaky expires=2025-06-30T15:00:00Z\nalice good\nbob flaky expires=2025-06-30T16:00:00Z\n")
	for user, keys := range map[string][]string{
		"alice": {"ssh-rsa FLAKY github:flaky", "ssh-ed25519 GOOD github:good"},
		"bob":   {"ssh-rsa FLAKY github:flaky expires=2025-12-31T00:00:00Z"},
	} {
		if _, err := cache.Write(user, keys); err != nil {
			t.Fatal(err)
		}
	}
	opts.Now = func() time.Time { return now }
	opts.Fetcher = fakeFetcher{
		"flaky": errors.New("github unreachable"),
		"good":  errors.New("github unreachable"),
	}

	if err := Run(context.Background(), opts); err == nil {
		t.Fatal("Run = nil, want transient fetch error")
	}
	if got, want := read(t, cache, "alice"), "ssh-ed25519 GOOD github:good\n"; got != want {
		t.Errorf("alice = %q, want %q (expired grant dropped, unrelated kept)", got, want)
	}
	if got, want := read(t, cache, "bob"), "ssh-rsa FLAKY github:flaky expires=2025-06-30T16:00:00Z\n"; got != want {
		t.Errorf("bob = %q, want %q (re-tagged with current expiration)", got, want)
	}
}

type countingFetcher struct {
	fakeFetcher
	mu *sync.Mutex
	n  map[string]int
}

func (c countingFetcher) Keys(ctx context.Context, user string) ([]string, error) {
	c.mu.Lock()
	c.n[user]++
	c.mu.Unlock()
	return c.fakeFetcher.Keys(ctx, user)
}

// A status reader holds the cache lock shared. Sync must wait for it rather
// than fail, and must save its state inside the same cache-lock window as
// its cache writes so readers never see one without the other.
func TestRunWaitsForStatusReaderAndSavesStateUnderCacheLock(t *testing.T) {
	opts, cache := setup(t, "alice octocat\n")
	opts.CacheLockPath = filepath.Join(t.TempDir(), "cache.lock")
	opts.StatePath = filepath.Join(t.TempDir(), "status.json")
	opts.Fetcher = fakeFetcher{"octocat": []string{"ssh-ed25519 A"}}

	f, err := os.OpenFile(opts.CacheLockPath, os.O_CREATE|os.O_RDONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() { done <- Run(context.Background(), opts) }()
	time.Sleep(200 * time.Millisecond)
	select {
	case err := <-done:
		t.Fatalf("Run returned %v while a status reader held the cache lock", err)
	default:
	}
	if _, err := os.Stat(opts.StatePath); err == nil {
		t.Error("state saved before the cache lock was acquired")
	}
	if got := read(t, cache, "alice"); got != "" {
		t.Errorf("cache written before the cache lock was acquired: %q", got)
	}

	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("Run = %v", err)
	}
	if st, err := syncstate.Load(opts.StatePath); err != nil || st.LastRun == nil {
		t.Errorf("state after run = %+v, %v", st, err)
	}
}

// A FIFO planted at the service-writable state path must not hang sync; the
// state is rebuilt and the FIFO replaced by a regular file.
func TestRunReplacesFIFOStateFile(t *testing.T) {
	opts, _ := setup(t, "alice octocat\n")
	opts.StatePath = filepath.Join(t.TempDir(), "status.json")
	opts.Fetcher = fakeFetcher{"octocat": []string{"ssh-ed25519 A"}}
	if err := syscall.Mkfifo(opts.StatePath, 0o644); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- Run(context.Background(), opts) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("sync blocked on a FIFO state file")
	}
	if fi, err := os.Lstat(opts.StatePath); err != nil || !fi.Mode().IsRegular() {
		t.Errorf("state file after sync: %v, %v", fi, err)
	}
}

func TestRunRecordsFingerprintHistory(t *testing.T) {
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
	const fp = "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"
	opts, _ := setup(t, "deploy contractor\n")
	opts.HistoryPath = filepath.Join(filepath.Dir(opts.ConfigPath), "fingerprints")
	opts.Fetcher = fakeFetcher{"contractor": []string{key}}

	// Dry runs leave the history alone.
	dry := opts
	dry.DryRun = true
	if err := Run(context.Background(), dry); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(opts.HistoryPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dry run wrote history: %v", err)
	}

	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(opts.HistoryPath)
	if err != nil {
		t.Fatal(err)
	}
	if want := fp + " deploy contractor "; !strings.Contains(string(b), want) {
		t.Errorf("history = %q, want a line starting %q", b, want)
	}

	// After revocation the key leaves the cache but stays in the history.
	if err := os.WriteFile(opts.ConfigPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if b2, err := os.ReadFile(opts.HistoryPath); err != nil || !strings.Contains(string(b2), fp+" deploy contractor ") {
		t.Errorf("history after revocation = %q, %v", b2, err)
	}
}

// The first sync with history enabled records the keys cached before it, so
// a key it rotates out (for example right after an upgrade) is not lost.
func TestRunSeedsHistoryFromExistingCache(t *testing.T) {
	const oldKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
	const oldFP = "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"
	const newKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMTaIf3m6OsSAxJqb3Exg/6zLci6OdqZnt2KTsd4Qd/E"
	opts, cache := setup(t, "deploy contractor\n")
	opts.HistoryPath = filepath.Join(filepath.Dir(opts.ConfigPath), "fingerprints")
	if _, err := cache.Write("deploy", []string{keycache.Line(oldKey, "contractor", time.Time{})}); err != nil {
		t.Fatal(err)
	}
	opts.Fetcher = fakeFetcher{"contractor": []string{newKey}}
	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if got := read(t, cache, "deploy"); strings.Contains(got, oldKey) {
		t.Fatalf("old key still cached: %q", got)
	}
	b, err := os.ReadFile(opts.HistoryPath)
	if err != nil || !strings.Contains(string(b), oldFP+" deploy contractor ") {
		t.Errorf("history = %q, %v; want the rotated-out key", b, err)
	}
}

func TestReadLock(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "cache.lock")

	// No lock file yet: nothing to wait for, and none is created.
	unlock, err := ReadLock(ctx, path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	unlock()
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("ReadLock created the lock file: %v", err)
	}

	release, err := waitLock(ctx, path, -1, -1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReadLock(ctx, path, 50*time.Millisecond); !errors.Is(err, ErrLocked) {
		t.Errorf("ReadLock while held exclusively = %v, want ErrLocked", err)
	}
	release()

	// Readers share the lock; a writer waits for them.
	r1, err := ReadLock(ctx, path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := ReadLock(ctx, path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	wctx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	if _, err := waitLock(wctx, path, -1, -1); err == nil {
		t.Error("writer took the lock while readers held it")
	}
	r1()
	r2()

	// A planted symlink or FIFO is rejected without blocking.
	link := filepath.Join(dir, "link.lock")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadLock(ctx, link, time.Second); err == nil {
		t.Error("ReadLock followed a symlink")
	}
	fifo := filepath.Join(dir, "fifo.lock")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadLock(ctx, fifo, time.Second); err == nil {
		t.Error("ReadLock accepted a FIFO")
	}
}

func TestRunSourceRestrictions(t *testing.T) {
	now := time.Date(2025, 6, 30, 15, 0, 0, 0, time.UTC)
	opts, cache := setup(t, "alice octocat from=10.8.0.0/16,203.0.113.7\n"+
		"alice defunkt\n"+ // unrestricted mapping for the same Linux user
		"bob octocat from=2001:db8::/32 expires=2025-07-01T00:00:00Z\n"+
		"carol octocat from=10.8.0.0/16\n"+
		"carol shared\n"+ // shares octocat's key, unrestricted: conflict
		"dave temp from=10.8.0.0/16 expires=2025-07-01T00:00:00Z\n"+
		"dave temp from=10.8.0.0/16 expires=2025-08-01T00:00:00Z\n"+ // same restriction: latest expiry wins
		"erin temp from=10.8.0.0/16\n"+
		"erin temp from=10.9.0.0/16\n"+ // same pair, different restriction: conflict
		"frank octocat from=10.8.0.0/16\n"+
		"frank twin from=10.8.0.0/16\n"+ // same key, same restriction: fine
		"grace octocat from=10.8.0.0/16 expires=2025-06-30T15:00:00Z\n"+ // expired, so no conflict
		"grace shared\n"+
		"heidi defunkt from=bastion.example.com\n") // invalid: skipped
	opts.Now = func() time.Time { return now }
	var logs strings.Builder
	opts.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	opts.Fetcher = fakeFetcher{
		"octocat": []string{"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOcto"},
		"shared":  []string{"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOcto comment", "ssh-rsa OWN"},
		"twin":    []string{"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOcto"},
		"defunkt": []string{"ssh-rsa DEF"},
		"temp":    []string{"ssh-ed25519 TEMP"},
	}

	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	for user, want := range map[string]string{
		"alice": `from="10.8.0.0/16,203.0.113.7" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOcto github:octocat` + "\n" +
			"ssh-rsa DEF github:defunkt\n",
		"bob": `from="2001:db8::/32" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOcto github:octocat expires=2025-07-01T00:00:00Z` + "\n",
		// The shared key is withheld entirely; shared's other key stays.
		"carol": `#gh-sks-withheld from="10.8.0.0/16" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOcto github:octocat` + "\n" +
			"#gh-sks-withheld ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOcto comment github:shared\n" +
			"ssh-rsa OWN github:shared\n",
		"dave": `from="10.8.0.0/16" ssh-ed25519 TEMP github:temp expires=2025-08-01T00:00:00Z` + "\n",
		"erin": `#gh-sks-withheld from="10.8.0.0/16" ssh-ed25519 TEMP github:temp` + "\n" +
			`#gh-sks-withheld from="10.9.0.0/16" ssh-ed25519 TEMP github:temp` + "\n",
		"frank": `from="10.8.0.0/16" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOcto github:octocat` + "\n" +
			`from="10.8.0.0/16" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOcto github:twin` + "\n",
		"grace": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOcto comment github:shared\nssh-rsa OWN github:shared\n",
		"heidi": "",
	} {
		if got := read(t, cache, user); got != want {
			t.Errorf("%s = %q, want %q", user, got, want)
		}
	}
	// Withheld lines never reach sshd.
	for user, want := range map[string]string{"carol": "ssh-rsa OWN github:shared\n", "erin": ""} {
		if got := string(keycache.Active([]byte(read(t, cache, user)), now)); got != want {
			t.Errorf("Active(%s) = %q, want %q", user, got, want)
		}
	}
	for _, want := range []string{
		"Not serving key granted with different source address restrictions",
		"linux_user=carol",
		`github_users=octocat,shared`,
		`from="10.8.0.0/16 | any"`,
		"linux_user=erin",
		"key=\"ssh-ed25519 SHA256:",
		"bastion.example.com",
		"hostnames are not supported",
	} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("logs missing %q:\n%s", want, logs.String())
		}
	}
}

func TestRunSourceRestrictionAppliesDuringOutage(t *testing.T) {
	// alice's restriction changed since the last sync and GitHub is down.
	opts, cache := setup(t, "alice flaky from=203.0.113.7\nbob flaky\n")
	for user, keys := range map[string][]string{
		"alice": {`from="10.8.0.0/16" ssh-rsa FLAKY github:flaky`},
		"bob":   {`from="10.8.0.0/16" ssh-rsa FLAKY github:flaky`},
	} {
		if _, err := cache.Write(user, keys); err != nil {
			t.Fatal(err)
		}
	}
	opts.Fetcher = fakeFetcher{"flaky": errors.New("github unreachable")}

	if err := Run(context.Background(), opts); err == nil {
		t.Fatal("Run = nil, want transient fetch error")
	}
	if got, want := read(t, cache, "alice"), `from="203.0.113.7" ssh-rsa FLAKY github:flaky`+"\n"; got != want {
		t.Errorf("alice = %q, want %q (re-tagged with current restriction)", got, want)
	}
	if got, want := read(t, cache, "bob"), "ssh-rsa FLAKY github:flaky\n"; got != want {
		t.Errorf("bob = %q, want %q (restriction removed)", got, want)
	}
}

// A key withheld for conflicting restrictions must stay withheld when a
// later sync cannot reach GitHub for the restricted owner but fetches the
// unrestricted one, rather than being served unrestricted again.
func TestRunConflictSurvivesOutage(t *testing.T) {
	opts, cache := setup(t, "carol octocat from=10.8.0.0/16\ncarol shared\n")
	const k = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOcto"
	opts.Fetcher = fakeFetcher{"octocat": []string{k}, "shared": []string{k, "ssh-rsa OWN"}}
	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	first := read(t, cache, "carol")

	opts.Fetcher = fakeFetcher{"octocat": errors.New("timeout"), "shared": []string{k, "ssh-rsa OWN"}}
	if err := Run(context.Background(), opts); err == nil {
		t.Fatal("Run = nil, want transient fetch error")
	}
	got := read(t, cache, "carol")
	if got != first {
		t.Errorf("carol after outage = %q, want unchanged %q", got, first)
	}
	if served := string(keycache.Active([]byte(got), time.Now())); served != "ssh-rsa OWN github:shared\n" {
		t.Errorf("served = %q, want only the unconflicted key", served)
	}

	// Once the restrictions agree, the key is served again even while the
	// restricted owner is still unreachable.
	if err := os.WriteFile(opts.ConfigPath, []byte("carol octocat from=10.8.0.0/16\ncarol shared from=10.8.0.0/16\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Run(context.Background(), opts); err == nil {
		t.Fatal("Run = nil, want transient fetch error")
	}
	want := `from="10.8.0.0/16" ` + k + " github:octocat\n" +
		`from="10.8.0.0/16" ` + k + " github:shared\n" +
		`from="10.8.0.0/16" ssh-rsa OWN github:shared` + "\n"
	if got := read(t, cache, "carol"); got != want {
		t.Errorf("carol after agreement = %q, want %q", got, want)
	}
}

// A withheld line damaged in the cache must still count during an outage,
// or the unrestricted owner's fetch would serve the key again.
func TestRunDamagedWithheldLineSurvivesOutage(t *testing.T) {
	opts, cache := setup(t, "carol octocat from=10.8.0.0/16\ncarol shared\n")
	const k = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOcto"
	if _, err := cache.Write("carol", []string{
		`#gh-sks-withheld from="10.8.0.0/16 ` + k + " github:octocat",
		"#gh-sks-withheld " + k + " github:shared",
	}); err != nil {
		t.Fatal(err)
	}
	opts.Fetcher = fakeFetcher{"octocat": errors.New("timeout"), "shared": []string{k}}
	if err := Run(context.Background(), opts); err == nil {
		t.Fatal("Run = nil, want transient fetch error")
	}
	got := read(t, cache, "carol")
	if served := string(keycache.Active([]byte(got), time.Now())); served != "" {
		t.Errorf("served = %q, want the key still withheld (cache %q)", served, got)
	}
}

// A damaged cache can't be rebuilt safely during an outage: whatever the
// damage, the entry is cleared, so nothing withheld is served and no grant
// the config has dropped survives.
func TestRunClearsDamagedCacheDuringOutage(t *testing.T) {
	const k = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOcto"
	for name, blocker := range map[string]string{
		"lost owner tag":  `#gh-sks-withheld from="10.8.0.0/16" ` + k,
		"split option":    `#gh-sks-withheld from="10.8.0.0/16, 203.0.113.7" ` + k + " github:octocat",
		"damaged owner":   `#gh-sks-withheld from="10.8.0.0/16" ` + k + " gitub:octocat",
		"damaged from":    `#gh-sks-withheld from="10.8.0.0/16 ` + k + " github:octocat",
		"misspelled from": `#gh-sks-withheld fron="10.8.0.0/16" ` + k + " github:octocat",
		"misspelled mark": `#gh-sks-withheId from="10.8.0.0/16" ` + k + " github:octocat",
	} {
		t.Run(name, func(t *testing.T) {
			opts, cache := setup(t, "carol octocat from=10.8.0.0/16\ncarol shared\n")
			lines := []string{blocker, "#gh-sks-withheld " + k + " github:shared"}
			if _, err := cache.Write("carol", lines); err != nil {
				t.Fatal(err)
			}
			opts.Fetcher = fakeFetcher{"octocat": errors.New("timeout"), "shared": []string{k}}
			err := Run(context.Background(), opts)
			if err == nil || !strings.Contains(err.Error(), "damaged") {
				t.Errorf("Run err = %v, want damaged-cache error", err)
			}
			if got := read(t, cache, "carol"); got != "" {
				t.Errorf("cache = %q, want cleared", got)
			}
		})
	}
}

// A damaged line must not keep a grant alive that the config has since
// removed or tightened, even while GitHub is unreachable.
func TestRunDamagedCacheDropsRemovedGrantsDuringOutage(t *testing.T) {
	opts, cache := setup(t, "carol flaky from=10.8.0.0/16\n")
	if _, err := cache.Write("carol", []string{
		"ssh-rsa FLAKY github:flaky",  // the old, unrestricted grant
		"ssh-rsa GONE github:removed", // a mapping no longer in the config
		"garbage",
	}); err != nil {
		t.Fatal(err)
	}
	opts.Fetcher = fakeFetcher{"flaky": errors.New("timeout")}
	if err := Run(context.Background(), opts); err == nil {
		t.Fatal("Run = nil, want error")
	}
	if got := read(t, cache, "carol"); got != "" {
		t.Errorf("cache = %q, want cleared", got)
	}
}

func TestRunClearsEntryThatWouldBeTooLarge(t *testing.T) {
	opts, cache := setup(t, "alice octocat\n")
	if _, err := cache.Write("alice", []string{"ssh-rsa OLD github:octocat"}); err != nil {
		t.Fatal(err)
	}
	opts.Fetcher = fakeFetcher{
		"octocat": []string{"ssh-ed25519 " + strings.Repeat("A", keycache.MaxEntrySize)},
	}
	if err := Run(context.Background(), opts); err == nil {
		t.Fatal("Run = nil, want size error")
	}
	if got := read(t, cache, "alice"); got != "" {
		t.Errorf("alice = %q, want cleared", got)
	}
}

func TestRunDryRunReportsEntryThatWouldBeTooLarge(t *testing.T) {
	opts, cache := setup(t, "alice octocat\n")
	if _, err := cache.Write("alice", []string{"ssh-rsa OLD github:octocat"}); err != nil {
		t.Fatal(err)
	}
	opts.DryRun = true
	opts.Fetcher = fakeFetcher{
		"octocat": []string{"ssh-ed25519 " + strings.Repeat("A", keycache.MaxEntrySize)},
	}
	if err := Run(context.Background(), opts); !errors.Is(err, keycache.ErrTooLarge) {
		t.Fatalf("Run = %v, want ErrTooLarge", err)
	}
	if got, want := read(t, cache, "alice"), "ssh-rsa OLD github:octocat\n"; got != want {
		t.Errorf("alice = %q, want untouched %q", got, want)
	}
}

// A sync after a user's only grant expires must keep their fetch history so
// status can still show the last successful fetch; removing the mapping
// from the config is what forgets it.
func TestRunKeepsHistoryAcrossExpiration(t *testing.T) {
	opts, _ := setup(t, "alice octocat expires=2026-01-01T13:00:00Z\n")
	opts.StatePath = filepath.Join(t.TempDir(), "status.json")
	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	now := t0
	opts.Now = func() time.Time { return now }
	opts.Fetcher = fakeFetcher{"octocat": []string{"ssh-ed25519 A"}}
	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}

	now = t0.Add(2 * time.Hour) // past the expiration
	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	st, err := syncstate.Load(opts.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	if u := st.Users["octocat"]; u == nil || u.LastSuccess == nil || !u.LastSuccess.Equal(t0) || !u.LastAttempt.Equal(t0) {
		t.Errorf("octocat after expiration = %+v, want history from %v kept", u, t0)
	}

	if err := os.WriteFile(opts.ConfigPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if st, err = syncstate.Load(opts.StatePath); err != nil {
		t.Fatal(err)
	}
	if u := st.Users["octocat"]; u != nil {
		t.Errorf("octocat after removal = %+v, want history dropped", u)
	}
}
