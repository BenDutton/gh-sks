package keysync

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BenDutton/gh-sks/internal/attribution"
	"github.com/BenDutton/gh-sks/internal/config"
	"github.com/BenDutton/gh-sks/internal/keycache"
)

func removeOpts(opts Options) RemoveOptions {
	return RemoveOptions{ConfigPath: opts.ConfigPath, Cache: opts.Cache, CacheLockPath: opts.CacheLockPath}
}

func setupRemove(t *testing.T, cfg string, cached map[string][]string) (Options, keycache.Cache) {
	t.Helper()
	opts, cache := setup(t, cfg)
	opts.CacheLockPath = filepath.Join(filepath.Dir(opts.LockPath), "cache.lock")
	for user, keys := range cached {
		if _, err := cache.Write(user, keys); err != nil {
			t.Fatal(err)
		}
	}
	return opts, cache
}

func mapping(t *testing.T, linux, gh string) config.Mapping {
	t.Helper()
	m, err := config.NewMapping(linux, gh)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func configured(t *testing.T, path string, m config.Mapping) bool {
	t.Helper()
	f, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, have := range f.Mappings {
		if have.Equal(m) {
			return true
		}
	}
	return false
}

// Remove works entirely offline: there is no fetcher, and keys from other
// mappings (same Linux user or same GitHub user) stay available.
func TestRemoveRevokesOnlyThatMapping(t *testing.T) {
	opts, cache := setupRemove(t, "alice octocat\nalice defunkt\nbob octocat\n", map[string][]string{
		"alice": {"ssh-ed25519 A github:octocat", "ssh-rsa A2 github:octocat", "ssh-rsa B github:defunkt"},
		"bob":   {"ssh-ed25519 A github:octocat"},
	})

	removed, err := Remove(context.Background(), removeOpts(opts), mapping(t, "alice", "OctoCat"))
	if err != nil || !removed {
		t.Fatalf("Remove = %v, %v; want true, nil", removed, err)
	}
	if got, want := read(t, cache, "alice"), "ssh-rsa B github:defunkt\n"; got != want {
		t.Errorf("alice = %q, want %q", got, want)
	}
	if got, want := read(t, cache, "bob"), "ssh-ed25519 A github:octocat\n"; got != want {
		t.Errorf("bob = %q, want untouched %q", got, want)
	}
	if configured(t, opts.ConfigPath, mapping(t, "alice", "octocat")) {
		t.Error("alice octocat still configured")
	}
}

func TestRemoveLastMappingDeletesEntry(t *testing.T) {
	opts, cache := setupRemove(t, "alice octocat\n", map[string][]string{
		"alice": {"ssh-ed25519 A github:octocat"},
	})
	if _, err := Remove(context.Background(), removeOpts(opts), mapping(t, "alice", "octocat")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(cache.Dir, "alice")); !os.IsNotExist(err) {
		t.Errorf("alice cache entry still exists (err=%v)", err)
	}
}

func TestRemoveNotFoundLeavesCache(t *testing.T) {
	opts, cache := setupRemove(t, "alice defunkt\n", map[string][]string{
		"alice": {"ssh-ed25519 A github:octocat"},
	})
	removed, err := Remove(context.Background(), removeOpts(opts), mapping(t, "alice", "octocat"))
	if err != nil || removed {
		t.Fatalf("Remove = %v, %v; want false, nil", removed, err)
	}
	if got := read(t, cache, "alice"); got != "ssh-ed25519 A github:octocat\n" {
		t.Errorf("alice = %q, want untouched", got)
	}
}

func TestRemoveReportsRevokeFailure(t *testing.T) {
	opts, _ := setupRemove(t, "alice octocat\n", nil)
	// A symlinked cache directory is refused by keycache.
	realDir := filepath.Join(t.TempDir(), "realDir")
	if err := os.Mkdir(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realDir, opts.Cache.Dir); err != nil {
		t.Fatal(err)
	}

	removed, err := Remove(context.Background(), removeOpts(opts), mapping(t, "alice", "octocat"))
	var re *RevokeError
	if !errors.As(err, &re) {
		t.Fatalf("err = %v, want *RevokeError", err)
	}
	if !removed {
		t.Error("removed = false, want true (config was updated)")
	}
	if configured(t, opts.ConfigPath, mapping(t, "alice", "octocat")) {
		t.Error("alice octocat still configured")
	}
}

func TestRemoveWaitsForCacheLock(t *testing.T) {
	opts, _ := setupRemove(t, "alice octocat\n", nil)
	unlock, err := waitLock(context.Background(), opts.CacheLockPath, -1, -1)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := Remove(ctx, removeOpts(opts), mapping(t, "alice", "octocat")); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline exceeded", err)
	}
	if !configured(t, opts.ConfigPath, mapping(t, "alice", "octocat")) {
		t.Error("config changed although the lock was never acquired")
	}
}

// hookFetcher runs hook once, during the first fetch, then serves keys.
type hookFetcher struct {
	keys map[string][]string
	hook func()
	done chan struct{}
}

func (f *hookFetcher) Keys(_ context.Context, user string) ([]string, error) {
	select {
	case <-f.done:
	default:
		close(f.done)
		f.hook()
	}
	return f.keys[user], nil
}

// A remove that completes while a sync is fetching keys must not be undone
// when that sync writes its (now stale) results.
func TestRunDoesNotRestoreMappingRemovedDuringFetch(t *testing.T) {
	opts, cache := setupRemove(t, "alice octocat\nalice defunkt\n", map[string][]string{
		"alice": {"ssh-ed25519 A github:octocat", "ssh-rsa B github:defunkt"},
	})
	opts.Concurrency = 1
	opts.Fetcher = &hookFetcher{
		keys: map[string][]string{"octocat": {"ssh-ed25519 A"}, "defunkt": {"ssh-rsa B"}},
		done: make(chan struct{}),
		hook: func() {
			if _, err := Remove(context.Background(), removeOpts(opts), mapping(t, "alice", "octocat")); err != nil {
				t.Errorf("Remove during sync: %v", err)
			}
			if got, want := read(t, cache, "alice"), "ssh-rsa B github:defunkt\n"; got != want {
				t.Errorf("alice after Remove = %q, want %q", got, want)
			}
		},
	}

	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if got, want := read(t, cache, "alice"), "ssh-rsa B github:defunkt\n"; got != want {
		t.Errorf("alice after sync = %q, want %q (removed keys restored)", got, want)
	}
}

// A sync that is ready to commit while a remove holds the cache lock must
// wait for it and then honour the removal.
func TestRunCommitWaitsForRemove(t *testing.T) {
	opts, cache := setupRemove(t, "alice octocat\nbob octocat\n", nil)
	unlock, err := waitLock(context.Background(), opts.CacheLockPath, -1, -1)
	if err != nil {
		t.Fatal(err)
	}
	fetched := make(chan struct{})
	opts.Fetcher = &hookFetcher{
		keys: map[string][]string{"octocat": {"ssh-ed25519 A"}},
		done: make(chan struct{}),
		hook: func() { close(fetched) },
	}

	runErr := make(chan error, 1)
	go func() { runErr <- Run(context.Background(), opts) }()

	<-fetched
	select {
	case err := <-runErr:
		t.Fatalf("Run finished while cache lock was held: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	// Simulate the locked part of Remove.
	if _, err := config.Remove(opts.ConfigPath, mapping(t, "alice", "octocat")); err != nil {
		t.Fatal(err)
	}
	unlock()

	if err := <-runErr; err != nil {
		t.Fatal(err)
	}
	if got := read(t, cache, "alice"); got != "" {
		t.Errorf("alice = %q, want no keys", got)
	}
	if got, want := read(t, cache, "bob"), "ssh-ed25519 A github:octocat\n"; got != want {
		t.Errorf("bob = %q, want %q", got, want)
	}
}

func TestRunConfigRemovedBeforeCommitWritesNothing(t *testing.T) {
	opts, cache := setupRemove(t, "alice octocat\n", map[string][]string{
		"alice": {"ssh-ed25519 OLD github:octocat"},
	})
	opts.Fetcher = &hookFetcher{
		keys: map[string][]string{"octocat": {"ssh-ed25519 NEW"}},
		done: make(chan struct{}),
		hook: func() { os.Remove(opts.ConfigPath) },
	}
	if err := Run(context.Background(), opts); err == nil {
		t.Fatal("Run = nil, want config-not-found error")
	}
	if got := read(t, cache, "alice"); got != "ssh-ed25519 OLD github:octocat\n" {
		t.Errorf("alice = %q, want untouched", got)
	}
}

// Remove must not read through, or write into, a symlink planted in the
// service-writable cache when it runs as root.
func TestRemoveDropsSymlinkedEntry(t *testing.T) {
	opts, cache := setupRemove(t, "alice octocat\n", nil)
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte(" secret \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cache.Dir, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(cache.Dir, "alice")
	if err := os.Symlink(secret, link); err != nil {
		t.Fatal(err)
	}

	if _, err := Remove(context.Background(), removeOpts(opts), mapping(t, "alice", "octocat")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(link); !os.IsNotExist(err) {
		t.Errorf("symlinked entry still present (err=%v)", err)
	}
	if b, _ := os.ReadFile(secret); string(b) != " secret \n" {
		t.Errorf("symlink target modified: %q", b)
	}
}

// Everything that touches the cache runs inside AsCacheOwner; the config
// edit does not.
func TestRemoveUsesCacheOwnerForCacheOnly(t *testing.T) {
	opts, cache := setupRemove(t, "alice octocat\nalice defunkt\n", map[string][]string{
		"alice": {"ssh-ed25519 A github:octocat", "ssh-rsa B github:defunkt"},
	})
	ro := removeOpts(opts)
	m := mapping(t, "alice", "octocat")
	var calls []bool // whether m was still configured at each call
	ro.AsCacheOwner = func(fn func() error) error {
		calls = append(calls, configured(t, opts.ConfigPath, m))
		return fn()
	}

	if _, err := Remove(context.Background(), ro, m); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 2 || !calls[0] || calls[1] {
		t.Errorf("AsCacheOwner calls (configured?) = %v, want [true false]: lock before config edit, revoke after", calls)
	}
	if got, want := read(t, cache, "alice"), "ssh-rsa B github:defunkt\n"; got != want {
		t.Errorf("alice = %q, want %q", got, want)
	}
}

func TestRemoveCacheOwnerFailureLeavesConfig(t *testing.T) {
	opts, _ := setupRemove(t, "alice octocat\n", nil)
	ro := removeOpts(opts)
	ro.AsCacheOwner = func(func() error) error { return errors.New("setresuid: EPERM") }
	if _, err := Remove(context.Background(), ro, mapping(t, "alice", "octocat")); err == nil {
		t.Fatal("Remove = nil, want error")
	}
	if !configured(t, opts.ConfigPath, mapping(t, "alice", "octocat")) {
		t.Error("config changed although the cache lock was never taken")
	}
}

func TestRemoveRevokesExpiringGrant(t *testing.T) {
	opts, cache := setupRemove(t, "alice octocat expires=2999-01-01T00:00:00Z\nalice defunkt\n", map[string][]string{
		"alice": {
			"ssh-ed25519 A github:octocat expires=2999-01-01T00:00:00Z",
			"ssh-rsa B github:defunkt",
		},
	})
	if _, err := Remove(context.Background(), removeOpts(opts), mapping(t, "alice", "octocat")); err != nil {
		t.Fatal(err)
	}
	if got, want := read(t, cache, "alice"), "ssh-rsa B github:defunkt\n"; got != want {
		t.Errorf("alice = %q, want %q", got, want)
	}
}

// An expiration changed while a sync is fetching must be the one written.
func TestRunCommitsExpiryChangedDuringFetch(t *testing.T) {
	opts, cache := setupRemove(t, "alice octocat\n", nil)
	opts.Now = func() time.Time { return time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC) }
	shorter := mapping(t, "alice", "octocat")
	shorter.Expires = time.Date(2030, 6, 1, 0, 0, 0, 0, time.UTC)
	opts.Fetcher = &hookFetcher{
		keys: map[string][]string{"octocat": {"ssh-ed25519 A"}},
		done: make(chan struct{}),
		hook: func() {
			if _, err := config.Add(opts.ConfigPath, shorter); err != nil {
				t.Error(err)
			}
		},
	}
	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if got, want := read(t, cache, "alice"), "ssh-ed25519 A github:octocat expires=2030-06-01T00:00:00Z\n"; got != want {
		t.Errorf("alice = %q, want %q", got, want)
	}
}

// Remove closes the revoked key's history period, so re-adding and syncing
// the mapping before the next scheduled sync starts a new period instead of
// covering the time access was revoked.
func TestRemoveClosesHistoryPeriod(t *testing.T) {
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
	opts, _ := setupRemove(t, "deploy contractor\n", map[string][]string{
		"deploy": {keycache.Line(key, "contractor", time.Time{})},
	})
	opts.HistoryPath = filepath.Join(filepath.Dir(opts.ConfigPath), "fingerprints")
	opts.Fetcher = fakeFetcher{"contractor": []string{key}}
	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}

	ro := removeOpts(opts)
	ro.HistoryPath = opts.HistoryPath
	if removed, err := Remove(context.Background(), ro, mapping(t, "deploy", "contractor")); err != nil || !removed {
		t.Fatalf("Remove = %v, %v", removed, err)
	}
	hist, err := attribution.ReadHistory(opts.HistoryPath)
	if err != nil || len(hist) != 1 || hist[0].Open {
		t.Fatalf("history after remove = %+v, %v; want one closed period", hist, err)
	}

	// Re-add and sync right away: a second period, not an extended one.
	if err := os.WriteFile(opts.ConfigPath, []byte("deploy contractor\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if hist, err := attribution.ReadHistory(opts.HistoryPath); err != nil || len(hist) != 2 {
		t.Errorf("history after re-add = %+v, %v; want 2 periods", hist, err)
	}
}

func TestRevokeDropsWithheldAndRestrictedLines(t *testing.T) {
	c := keycache.Cache{Dir: t.TempDir(), UID: -1, GID: -1}
	if _, err := c.Write("carol", []string{
		`#gh-sks-withheld from="10.8.0.0/16" ssh-ed25519 K github:octocat`,
		`from="10.9.0.0/16" ssh-rsa R github:octocat`,
		"#gh-sks-withheld ssh-ed25519 K github:shared",
		"ssh-rsa OWN github:shared",
	}); err != nil {
		t.Fatal(err)
	}
	if err := revoke(c, config.Mapping{LinuxUser: "carol", GitHubUser: "OctoCat"}); err != nil {
		t.Fatal(err)
	}
	b, _ := c.Read("carol")
	if want := "#gh-sks-withheld ssh-ed25519 K github:shared\nssh-rsa OWN github:shared\n"; string(b) != want {
		t.Errorf("carol = %q, want %q", b, want)
	}
}

// Removing an unrelated mapping must not drop another user's damaged
// withheld line, which still holds back the shared key at login.
func TestRevokeKeepsOthersDamagedLines(t *testing.T) {
	c := keycache.Cache{Dir: t.TempDir(), UID: -1, GID: -1}
	lines := []string{
		`#gh-sks-withheld from="bad" ssh-ed25519 K github:octocat`,
		"#gh-sks-withheld ssh-ed25519 K github:shared",
		"ssh-rsa BOB github:bob",
		`from="bad" ssh-rsa BOB2 github:bob`,
	}
	if _, err := c.Write("carol", lines); err != nil {
		t.Fatal(err)
	}
	if err := revoke(c, config.Mapping{LinuxUser: "carol", GitHubUser: "bob"}); err != nil {
		t.Fatal(err)
	}
	b, _ := c.Read("carol")
	if want := lines[0] + "\n" + lines[1] + "\n"; string(b) != want {
		t.Errorf("carol = %q, want %q", b, want)
	}
	if served := keycache.Active(b, time.Now()); len(served) != 0 {
		t.Errorf("served = %q, want nothing", served)
	}
}
