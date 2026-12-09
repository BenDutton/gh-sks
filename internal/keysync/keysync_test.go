package keysync

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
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

// testNow is the default sync time. Successful fetches, and cached keys
// first seen without a sync time, are stamped with it.
var testNow = time.Date(2025, 6, 30, 15, 0, 0, 0, time.UTC)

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
		Now:        func() time.Time { return testNow },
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

	if got, want := read(t, cache, "alice"), "ssh-ed25519 A synced=2025-06-30T15:00:00Z github:octocat\nssh-rsa B synced=2025-06-30T15:00:00Z github:defunkt\n"; got != want {
		t.Errorf("alice = %q, want %q", got, want)
	}
	if got, want := read(t, cache, "bob"), "ssh-rsa OLD synced=2025-06-30T15:00:00Z github:flaky\n"; got != want {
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

	wantAlice := "ssh-ed25519 GOOD_NEW synced=2025-06-30T15:00:00Z github:good\nssh-rsa FLAKY_CACHED synced=2025-06-30T15:00:00Z github:flaky\n"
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
	if got := read(t, cache, "bob"); got != "ssh-rsa B synced=2026-01-01T12:00:00Z github:flaky\n" {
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
	if got, want := read(t, cache, "alice"), "ssh-rsa DEF synced=2025-06-30T15:00:00Z github:defunkt\n"; got != want {
		t.Errorf("alice = %q, want %q", got, want)
	}
	if got, want := read(t, cache, "bob"), "ssh-ed25519 OCTO synced=2025-06-30T15:00:00Z github:octocat expires=2025-07-01T00:00:00Z\n"; got != want {
		t.Errorf("bob = %q, want %q", got, want)
	}
	if got := read(t, cache, "carol"); got != "" {
		t.Errorf("carol = %q, want removed", got)
	}
	if got, want := read(t, cache, "dave"), "ssh-ed25519 TEMP synced=2025-06-30T15:00:00Z github:temp expires=2025-08-01T00:00:00Z\n"; got != want {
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
	if got, want := read(t, cache, "alice"), "ssh-ed25519 GOOD synced=2025-06-30T15:00:00Z github:good\n"; got != want {
		t.Errorf("alice = %q, want %q (expired grant dropped, unrelated kept)", got, want)
	}
	if got, want := read(t, cache, "bob"), "ssh-rsa FLAKY synced=2025-06-30T15:00:00Z github:flaky expires=2025-06-30T16:00:00Z\n"; got != want {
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

// recordingHandler keeps log records so tests can check warnings.
type recordingHandler struct {
	mu      *sync.Mutex
	records *[]slog.Record
	attrs   []slog.Attr
}

func newRecorder() (*slog.Logger, func() []slog.Record) {
	var recs []slog.Record
	h := recordingHandler{mu: &sync.Mutex{}, records: &recs}
	return slog.New(h), func() []slog.Record {
		h.mu.Lock()
		defer h.mu.Unlock()
		return append([]slog.Record(nil), recs...)
	}
}

func (h recordingHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h recordingHandler) Handle(_ context.Context, r slog.Record) error {
	r = r.Clone()
	r.AddAttrs(h.attrs...)
	h.mu.Lock()
	*h.records = append(*h.records, r)
	h.mu.Unlock()
	return nil
}
func (h recordingHandler) WithAttrs(a []slog.Attr) slog.Handler {
	h.attrs = append(append([]slog.Attr(nil), h.attrs...), a...)
	return h
}
func (h recordingHandler) WithGroup(string) slog.Handler { return h }

// logged reports whether a record at level mentions msg and github user gh.
func logged(recs []slog.Record, level slog.Level, msg, gh string) bool {
	for _, r := range recs {
		if r.Level != level || !strings.Contains(r.Message, msg) {
			continue
		}
		found := false
		r.Attrs(func(a slog.Attr) bool {
			if a.Key == "github_user" && a.Value.String() == gh {
				found = true
				return false
			}
			return true
		})
		if found {
			return true
		}
	}
	return false
}

func TestRunPartialFailureOnlyRefreshesFetchedUsers(t *testing.T) {
	opts, cache := setup(t, "alice good\nalice flaky\n")
	if _, err := cache.Write("alice", []string{
		"ssh-ed25519 GOOD_OLD synced=2025-06-29T15:00:00Z github:good",
		"ssh-rsa FLAKY synced=2025-06-29T15:00:00Z github:flaky",
	}); err != nil {
		t.Fatal(err)
	}
	opts.Fetcher = fakeFetcher{
		"good":  []string{"ssh-ed25519 GOOD_NEW"},
		"flaky": errors.New("timeout"),
	}
	if err := Run(context.Background(), opts); err == nil {
		t.Fatal("Run = nil, want transient fetch error")
	}
	want := "ssh-ed25519 GOOD_NEW synced=2025-06-30T15:00:00Z github:good\n" +
		"ssh-rsa FLAKY synced=2025-06-29T15:00:00Z github:flaky\n"
	if got := read(t, cache, "alice"); got != want {
		t.Errorf("alice = %q, want %q", got, want)
	}
}

func TestRunUpgradeFromCacheWithoutSyncTimes(t *testing.T) {
	opts, cache := setup(t, "alice flaky max_stale=1h\n")
	if _, err := cache.Write("alice", []string{"ssh-rsa FLAKY github:flaky"}); err != nil {
		t.Fatal(err)
	}
	opts.Fetcher = fakeFetcher{"flaky": errors.New("timeout")}

	// The first sync after upgrading cannot tell how old the keys are, so it
	// keeps them and starts their clock now instead of cutting them off.
	if err := Run(context.Background(), opts); err == nil {
		t.Fatal("Run = nil, want transient fetch error")
	}
	want := "ssh-rsa FLAKY synced=2025-06-30T15:00:00Z github:flaky\n"
	if got := read(t, cache, "alice"); got != want {
		t.Errorf("after first sync = %q, want %q", got, want)
	}

	// The clock then runs from that sync, not from each later failed one.
	opts.Now = func() time.Time { return testNow.Add(59 * time.Minute) }
	_ = Run(context.Background(), opts)
	if got := read(t, cache, "alice"); got != want {
		t.Errorf("before cutoff = %q, want %q", got, want)
	}
	// At the cutoff the keys are reported as no longer served (logins
	// refuse them) but kept, with their sync time, for a later recovery.
	log, records := newRecorder()
	opts.Logger = log
	opts.Now = func() time.Time { return testNow.Add(time.Hour) }
	_ = Run(context.Background(), opts)
	if got := read(t, cache, "alice"); got != want {
		t.Errorf("at cutoff = %q, want %q", got, want)
	}
	if !logged(records(), slog.LevelError, "no longer served", "flaky") {
		t.Error("cutoff not logged")
	}
}

func TestRunMaxStaleWarningAndCutoff(t *testing.T) {
	// synced is 2025-06-30T15:00:00Z; vary the clock against a 4h limit.
	opts, cache := setup(t, "alice flaky max_stale=4h\nalice good\n")
	seed := []string{
		"ssh-rsa FLAKY synced=2025-06-30T15:00:00Z github:flaky",
		"ssh-ed25519 GOOD synced=2025-06-30T15:00:00Z github:good",
	}
	opts.Fetcher = fakeFetcher{
		"flaky": errors.New("timeout"),
		"good":  []string{"ssh-ed25519 GOOD"},
	}
	for _, tc := range []struct {
		age            time.Duration
		warn, enforced bool
	}{
		{2*time.Hour - time.Second, false, false},
		{2 * time.Hour, true, false}, // half of max_stale
		{4*time.Hour - time.Second, true, false},
		{4 * time.Hour, false, true}, // enforced
	} {
		if _, err := cache.Write("alice", seed); err != nil {
			t.Fatal(err)
		}
		log, records := newRecorder()
		opts.Logger = log
		opts.Now = func() time.Time { return testNow.Add(tc.age) }
		if err := Run(context.Background(), opts); err == nil {
			t.Fatal("Run = nil, want transient fetch error")
		}
		got := read(t, cache, "alice")
		// Kept either way: logins enforce the cutoff, and the keys come
		// back into use if the limit is raised or a sync succeeds.
		if !strings.Contains(got, "FLAKY synced=2025-06-30T15:00:00Z") {
			t.Errorf("age %v: cache = %q, want flaky kept with its sync time", tc.age, got)
		}
		if !strings.Contains(got, "GOOD") {
			t.Errorf("age %v: unrelated mapping lost: %q", tc.age, got)
		}
		recs := records()
		if w := logged(recs, slog.LevelWarn, "will stop being served", "flaky"); w != tc.warn {
			t.Errorf("age %v: half-way warning = %v, want %v", tc.age, w, tc.warn)
		}
		if e := logged(recs, slog.LevelError, "no longer served", "flaky"); e != tc.enforced {
			t.Errorf("age %v: enforcement error = %v, want %v", tc.age, e, tc.enforced)
		}
	}
}

func TestRunMaxStaleSettingLevels(t *testing.T) {
	// Keys last synced 2 days ago; GitHub is down for everyone.
	const config = "alice builtin\n" +
		"alice global\n" +
		"alice short max_stale=1d\n" +
		"alice long max_stale=3d\n" +
		"alice never max_stale=off\n"
	var seed []string
	for _, gh := range []string{"builtin", "global", "short", "long", "never"} {
		seed = append(seed, "ssh-ed25519 "+strings.ToUpper(gh)+" synced=2025-06-28T15:00:00Z github:"+gh)
	}
	fetcher := fakeFetcher{}
	for _, gh := range []string{"builtin", "global", "short", "long", "never"} {
		fetcher[gh] = errors.New("unreachable")
	}

	for _, tc := range []struct {
		settings string
		want     []string
	}{
		// No settings file: built-in 7d keeps the unset mappings.
		{"", []string{"BUILTIN", "GLOBAL", "LONG", "NEVER"}},
		// Global 1d cuts off the unset mappings, but per-mapping values win.
		{"max_stale = 1d\n", []string{"LONG", "NEVER"}},
		// Global off keeps unset mappings; per-mapping 1d still applies.
		{"max_stale = off\n", []string{"BUILTIN", "GLOBAL", "LONG", "NEVER"}},
		// An invalid global value falls back to the built-in default.
		{"max_stale = soon\n", []string{"BUILTIN", "GLOBAL", "LONG", "NEVER"}},
	} {
		opts, cache := setup(t, config)
		if tc.settings != "" {
			opts.SettingsPath = filepath.Join(t.TempDir(), "gh-sks.conf")
			if err := os.WriteFile(opts.SettingsPath, []byte(tc.settings), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := cache.Write("alice", seed); err != nil {
			t.Fatal(err)
		}
		opts.Fetcher = fetcher
		log, records := newRecorder()
		opts.Logger = log
		_ = Run(context.Background(), opts)
		recs := records()
		got := read(t, cache, "alice")
		for _, k := range []string{"BUILTIN", "GLOBAL", "SHORT", "LONG", "NEVER"} {
			if !strings.Contains(got, k) {
				t.Errorf("settings %q: %s dropped from the cache, want it kept", tc.settings, k)
			}
			want := slices.Contains(tc.want, k)
			if cut := logged(recs, slog.LevelError, "no longer served", strings.ToLower(k)); cut == want {
				t.Errorf("settings %q: %s cut off = %v, want %v", tc.settings, k, cut, !want)
			}
		}
	}
}

func TestRunSkipsInvalidMaxStale(t *testing.T) {
	opts, cache := setup(t, "alice octocat max_stale=soon\nbob octocat\n")
	log, records := newRecorder()
	opts.Logger = log
	opts.Fetcher = fakeFetcher{"octocat": []string{"ssh-ed25519 A"}}
	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if got := read(t, cache, "alice"); got != "" {
		t.Errorf("alice = %q, want no keys for malformed mapping", got)
	}
	if got := read(t, cache, "bob"); got == "" {
		t.Error("bob lost keys")
	}
	warned := false
	for _, r := range records() {
		if r.Level == slog.LevelWarn && strings.Contains(r.Message, "malformed") {
			warned = true
		}
	}
	if !warned {
		t.Error("no warning for malformed max_stale")
	}
}

// fetchFunc adapts a function to Fetcher.
type fetchFunc func(ctx context.Context, user string) ([]string, error)

func (f fetchFunc) Keys(ctx context.Context, user string) ([]string, error) { return f(ctx, user) }

// Each user's keys are stamped with the time their own fetch completed, not
// the time the sync started, so a slow sync cannot age fresh keys.
func TestRunStampsEachFetchWhenItCompletes(t *testing.T) {
	opts, cache := setup(t, "alice octocat\n")
	clock := testNow
	var mu sync.Mutex
	opts.Now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return clock
	}
	opts.Fetcher = fetchFunc(func(context.Context, string) ([]string, error) {
		mu.Lock()
		clock = clock.Add(10 * time.Minute) // a slow request
		mu.Unlock()
		return []string{"ssh-ed25519 A"}, nil
	})
	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if got, want := read(t, cache, "alice"), "ssh-ed25519 A synced=2025-06-30T15:10:00Z github:octocat\n"; got != want {
		t.Errorf("alice = %q, want %q", got, want)
	}
}

// A max_stale changed while a sync is fetching must be the one the sync
// commits with, as it already is at login.
func TestRunReloadsSettingsBeforeCommit(t *testing.T) {
	opts, cache := setup(t, "alice flaky\n")
	opts.CacheLockPath = filepath.Join(filepath.Dir(opts.LockPath), "cache.lock")
	opts.SettingsPath = filepath.Join(t.TempDir(), "gh-sks.conf")
	if err := os.WriteFile(opts.SettingsPath, []byte("max_stale = 1d\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Two days old: past the 1d limit read at the start of the sync.
	if _, err := cache.Write("alice", []string{"ssh-rsa FLAKY synced=2025-06-28T15:00:00Z github:flaky"}); err != nil {
		t.Fatal(err)
	}
	opts.Fetcher = fetchFunc(func(context.Context, string) ([]string, error) {
		if err := os.WriteFile(opts.SettingsPath, []byte("max_stale = off\n"), 0o644); err != nil {
			t.Error(err)
		}
		return nil, errors.New("timeout")
	})
	log, records := newRecorder()
	opts.Logger = log
	_ = Run(context.Background(), opts)
	if got := read(t, cache, "alice"); !strings.Contains(got, "FLAKY") {
		t.Errorf("alice = %q, want keys kept", got)
	}
	if logged(records(), slog.LevelError, "no longer served", "flaky") {
		t.Error("cutoff applied under the old 1d limit, want the new max_stale = off")
	}
}

// Problems with the settings read that a sync commits under are logged,
// once, even when the file breaks while keys are being fetched.
func TestRunLogsSettingsProblemsOnce(t *testing.T) {
	for _, before := range []string{"max_stale = 1d\n", "max_stale = soon\n"} {
		opts, _ := setup(t, "alice octocat\n")
		opts.CacheLockPath = filepath.Join(filepath.Dir(opts.LockPath), "cache.lock")
		opts.SettingsPath = filepath.Join(t.TempDir(), "gh-sks.conf")
		if err := os.WriteFile(opts.SettingsPath, []byte(before), 0o644); err != nil {
			t.Fatal(err)
		}
		log, records := newRecorder()
		opts.Logger = log
		opts.Fetcher = fetchFunc(func(context.Context, string) ([]string, error) {
			if err := os.WriteFile(opts.SettingsPath, []byte("max_stale = soon\n"), 0o644); err != nil {
				t.Error(err)
			}
			return []string{"ssh-ed25519 A"}, nil
		})
		if err := Run(context.Background(), opts); err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, r := range records() {
			if r.Level == slog.LevelWarn && strings.Contains(r.Message, "invalid max_stale") {
				n++
			}
		}
		if n != 1 {
			t.Errorf("settings %q then invalid: %d warnings, want 1", before, n)
		}
	}
}

// Keys cached before sync times were recorded start their clock when the
// sync writes them, not when it started, so slow fetches cannot use up the
// grace before the keys are first stamped.
func TestRunStartsLegacyClockAfterFetching(t *testing.T) {
	opts, cache := setup(t, "alice flaky max_stale=1m\n")
	if _, err := cache.Write("alice", []string{"ssh-rsa FLAKY github:flaky"}); err != nil {
		t.Fatal(err)
	}
	clock := testNow
	var mu sync.Mutex
	opts.Now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return clock
	}
	opts.Fetcher = fetchFunc(func(context.Context, string) ([]string, error) {
		mu.Lock()
		clock = clock.Add(5 * time.Minute) // a fetch that times out slowly
		mu.Unlock()
		return nil, errors.New("timeout")
	})
	_ = Run(context.Background(), opts)
	if got, want := read(t, cache, "alice"), "ssh-rsa FLAKY synced=2025-06-30T15:05:00Z github:flaky\n"; got != want {
		t.Errorf("alice = %q, want %q", got, want)
	}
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
	if _, err := cache.Write("deploy", []string{keycache.Line(keycache.Entry{Key: oldKey, GitHubUser: "contractor", Expires: time.Time{}})}); err != nil {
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

// A failed user's keys are judged at the time the cache is written: keys
// that pass max_stale while other users are being fetched are reported as
// no longer served, as logins already refuse them, not as kept in use.
func TestRunCutoffUsesCommitTime(t *testing.T) {
	opts, cache := setup(t, "alice flaky max_stale=1h\n")
	if _, err := cache.Write("alice", []string{"ssh-rsa FLAKY synced=2025-06-30T14:01:00Z github:flaky"}); err != nil {
		t.Fatal(err)
	}
	clock := testNow // 59 minutes after the keys were synced
	var mu sync.Mutex
	opts.Now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return clock
	}
	opts.Fetcher = fetchFunc(func(context.Context, string) ([]string, error) {
		mu.Lock()
		clock = clock.Add(2 * time.Minute) // a slow batch of fetches
		mu.Unlock()
		return nil, errors.New("timeout")
	})
	log, records := newRecorder()
	opts.Logger = log
	_ = Run(context.Background(), opts)
	if !logged(records(), slog.LevelError, "no longer served", "flaky") {
		t.Error("keys past max_stale at commit time not reported as cut off")
	}
	if got, want := read(t, cache, "alice"), "ssh-rsa FLAKY synced=2025-06-30T14:01:00Z github:flaky\n"; got != want {
		t.Errorf("alice = %q, want %q (kept with its sync time)", got, want)
	}
}

// A key kept past its max_stale is no longer served, so the fingerprint
// history ends its period: logins are not attributed to it.
func TestRunHistoryEndsAtMaxStale(t *testing.T) {
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
	const fp = "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"
	opts, _ := setup(t, "deploy flaky max_stale=1h\n")
	opts.HistoryPath = filepath.Join(filepath.Dir(opts.ConfigPath), "fingerprints")
	opts.Fetcher = fakeFetcher{"flaky": []string{key}}
	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	open := fp + " deploy flaky " + testNow.Format(time.RFC3339) + " " + testNow.Format(time.RFC3339) + " open"
	if b, _ := os.ReadFile(opts.HistoryPath); !strings.Contains(string(b), open) {
		t.Fatalf("history = %q, want %q", b, open)
	}

	// GitHub fails for two hours: the key stays cached but its period ends
	// at the last sync that saw it served.
	opts.Fetcher = fetchFunc(func(context.Context, string) ([]string, error) { return nil, errors.New("timeout") })
	opts.Now = func() time.Time { return testNow.Add(2 * time.Hour) }
	_ = Run(context.Background(), opts)
	// It ends at the max_stale cutoff, an hour after the sync.
	closed := fp + " deploy flaky " + testNow.Format(time.RFC3339) + " " + testNow.Add(time.Hour).Format(time.RFC3339) + " closed"
	if b, _ := os.ReadFile(opts.HistoryPath); !strings.Contains(string(b), closed) {
		t.Errorf("history = %q, want %q", b, closed)
	}
}

// When syncs stop for longer than max_stale and then succeed, the refreshed
// key starts a new period rather than extending the old one over the time
// it was not served.
func TestRunHistoryDoesNotBridgeStaleGap(t *testing.T) {
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
	const fp = "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"
	opts, _ := setup(t, "deploy flaky max_stale=1h\n")
	opts.HistoryPath = filepath.Join(filepath.Dir(opts.ConfigPath), "fingerprints")
	opts.Fetcher = fakeFetcher{"flaky": []string{key}}
	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	later := testNow.Add(2 * time.Hour) // no sync ran in between
	opts.Now = func() time.Time { return later }
	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(opts.HistoryPath)
	for _, want := range []string{
		fp + " deploy flaky " + testNow.Format(time.RFC3339) + " " + testNow.Add(time.Hour).Format(time.RFC3339) + " closed",
		fp + " deploy flaky " + later.Format(time.RFC3339) + " " + later.Format(time.RFC3339) + " open",
	} {
		if !strings.Contains(string(b), want) {
			t.Errorf("history lacks %q:\n%s", want, b)
		}
	}
}

// A key a sync finds gone from GitHub was last seen by the previous sync:
// recording the old cache before the commit must not move that sighting to
// now, which would make logins in between look certain.
func TestRunKeepsLastSightingOfRemovedKeys(t *testing.T) {
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
	const fp = "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"
	opts, _ := setup(t, "deploy octocat\n")
	opts.HistoryPath = filepath.Join(filepath.Dir(opts.ConfigPath), "fingerprints")
	opts.Fetcher = fakeFetcher{"octocat": []string{key}}
	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	opts.Fetcher = fakeFetcher{"octocat": nil} // key deleted on GitHub
	opts.Now = func() time.Time { return testNow.Add(2 * time.Hour) }
	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	ts := testNow.Format(time.RFC3339)
	if b, _ := os.ReadFile(opts.HistoryPath); !strings.Contains(string(b), fp+" deploy octocat "+ts+" "+ts+" closed") {
		t.Errorf("history = %q, want the period to end at the first sync", b)
	}
}

// A key restored by a hand edit is served from some time after its old
// period ended; a sync that then refreshes it must keep that interval
// uncertain instead of starting the period at the refresh.
func TestRunNotesHandRestoredKeysBeforeRefreshing(t *testing.T) {
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
	const fp = "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"
	opts, _ := setup(t, "deploy flaky max_stale=1h\n")
	opts.HistoryPath = filepath.Join(filepath.Dir(opts.ConfigPath), "fingerprints")
	opts.Fetcher = fakeFetcher{"flaky": []string{key}}
	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	// GitHub fails past the cutoff: the period closes at testNow+1h.
	opts.Fetcher = fetchFunc(func(context.Context, string) ([]string, error) { return nil, errors.New("timeout") })
	opts.Now = func() time.Time { return testNow.Add(2 * time.Hour) }
	_ = Run(context.Background(), opts)
	// An admin raises the limit by hand; the next sync succeeds.
	if err := os.WriteFile(opts.ConfigPath, []byte("deploy flaky max_stale=off\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	opts.Fetcher = fakeFetcher{"flaky": []string{key}}
	later := testNow.Add(4 * time.Hour)
	opts.Now = func() time.Time { return later }
	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	want := fp + " deploy flaky " + testNow.Add(time.Hour).Format(time.RFC3339) + "~" + later.Format(time.RFC3339) + " " + later.Format(time.RFC3339) + " open"
	if b, _ := os.ReadFile(opts.HistoryPath); !strings.Contains(string(b), want) {
		t.Errorf("history lacks %q:\n%s", want, b)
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
