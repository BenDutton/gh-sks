package keysync

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/BenDutton/gh-sks/internal/github"
	"github.com/BenDutton/gh-sks/internal/syncstate"
)

// fakeIDs answers GitHub API lookups. Values are an int64 account ID or an
// error. Renamed maps IDs to their current login for UserByID.
type fakeIDs struct {
	mu      sync.Mutex
	users   map[string]any
	renamed map[int64]string
	byIDErr error    // returned by UserByID for IDs not in renamed, when set
	calls   []string // "name etag"
	byID    int
}

func (f *fakeIDs) LookupUser(_ context.Context, name, etag string) (github.UserLookup, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, name+" "+etag)
	switch v := f.users[name].(type) {
	case int64:
		tag := fmt.Sprintf(`"%s-%d"`, name, v)
		if etag == tag {
			return github.UserLookup{ETag: etag, NotModified: true}, nil
		}
		return github.UserLookup{User: github.User{Login: name, ID: v}, ETag: tag}, nil
	case error:
		return github.UserLookup{}, v
	}
	return github.UserLookup{}, github.ErrNotFound
}

func (f *fakeIDs) UserByID(_ context.Context, id int64) (github.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.byID++
	if f.byIDErr != nil {
		if _, ok := f.renamed[id]; !ok {
			return github.User{}, f.byIDErr
		}
	}
	if login, ok := f.renamed[id]; ok {
		return github.User{Login: login, ID: id}, nil
	}
	return github.User{}, github.ErrNotFound
}

func pinnedSetup(t *testing.T, config string) (Options, *bytes.Buffer) {
	t.Helper()
	opts, _ := setup(t, config)
	opts.IDStatePath = filepath.Join(filepath.Dir(opts.ConfigPath), "github_ids.json")
	var logs bytes.Buffer
	opts.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	return opts, &logs
}

func TestRunPinnedMatch(t *testing.T) {
	opts, logs := pinnedSetup(t, "alice octocat id=1\n")
	opts.Fetcher = fakeFetcher{"octocat": []string{"ssh-ed25519 A"}}
	opts.IDChecker = &fakeIDs{users: map[string]any{"octocat": int64(1)}}
	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if got, want := read(t, opts.Cache, "alice"), "ssh-ed25519 A github:octocat id=1\n"; got != want {
		t.Errorf("alice = %q, want %q", got, want)
	}
	if strings.Contains(logs.String(), "not pinned") {
		t.Errorf("warned about a pinned mapping:\n%s", logs)
	}
}

func TestRunPinnedMismatchDropsKeys(t *testing.T) {
	// Someone else registered "octocat" after the pinned account let it go.
	// Both the key fetch and the API lookup succeed.
	opts, logs := pinnedSetup(t, "alice octocat id=1\nalice defunkt id=2\nbob octocat\n")
	if _, err := opts.Cache.Write("alice", []string{"ssh-ed25519 OLD github:octocat", "ssh-rsa D github:defunkt"}); err != nil {
		t.Fatal(err)
	}
	opts.Fetcher = fakeFetcher{"octocat": []string{"ssh-ed25519 ATTACKER"}, "defunkt": []string{"ssh-rsa D"}}
	opts.IDChecker = &fakeIDs{users: map[string]any{"octocat": int64(666), "defunkt": int64(2)}}

	err := Run(context.Background(), opts)
	if err == nil || !strings.Contains(err.Error(), "belongs to id 666, pinned to 1") {
		t.Errorf("Run err = %v, want mismatch error", err)
	}
	if got, want := read(t, opts.Cache, "alice"), "ssh-rsa D github:defunkt id=2\n"; got != want {
		t.Errorf("alice = %q, want %q", got, want)
	}
	// bob's unpinned mapping is not checked, as before.
	if got, want := read(t, opts.Cache, "bob"), "ssh-ed25519 ATTACKER github:octocat\n"; got != want {
		t.Errorf("bob = %q, want %q", got, want)
	}
	for _, want := range []string{"pinned_id=1", "current_id=666", "not pinned", "sudo gh-sks add --repin alice octocat"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("logs missing %q:\n%s", want, logs)
		}
	}

	// A recent rejection of the same pin is reused instead of spending
	// quota on every sync; the keys stay refused.
	ids := &fakeIDs{users: map[string]any{"octocat": int64(666), "defunkt": int64(2)}}
	opts.IDChecker = ids
	if err := Run(context.Background(), opts); err == nil {
		t.Error("second Run = nil, want mismatch error")
	}
	if len(ids.calls) != 0 {
		t.Errorf("API calls = %q, want the recent rejection reused", ids.calls)
	}
	if got := read(t, opts.Cache, "alice"); strings.Contains(got, "octocat") {
		t.Errorf("alice = %q, want no octocat keys", got)
	}
}

func TestRunChangedKeysForceFreshCheck(t *testing.T) {
	// The name changes hands while a successful check is still within the
	// interval. The new owner's keys differ from those accepted before, so
	// they must not be accepted on the strength of the cached result.
	now := time.Date(2025, 6, 30, 12, 0, 0, 0, time.UTC)
	opts, logs := pinnedSetup(t, "alice octocat id=1 expires=2999-01-01T00:00:00Z\n")
	defer func() {
		if t.Failed() {
			t.Log(logs)
		}
	}()
	opts.Now = func() time.Time { return now }
	opts.Fetcher = fakeFetcher{"octocat": []string{"ssh-ed25519 VICTIM"}}
	ids := &fakeIDs{users: map[string]any{"octocat": int64(1)}}
	opts.IDChecker = ids
	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}

	now = now.Add(15 * time.Minute)
	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if len(ids.calls) != 1 {
		t.Fatalf("calls = %q, want no re-check while keys are unchanged", ids.calls)
	}

	now = now.Add(15 * time.Minute)
	opts.Fetcher = fakeFetcher{"octocat": []string{"ssh-ed25519 ATTACKER"}}
	ids.users["octocat"] = int64(666)
	if err := Run(context.Background(), opts); err == nil {
		t.Fatal("Run = nil, want mismatch error")
	}
	if len(ids.calls) != 2 {
		t.Errorf("calls = %q, want a forced re-check", ids.calls)
	}
	if got := read(t, opts.Cache, "alice"); got != "" {
		t.Errorf("alice = %q, want takeover keys refused", got)
	}

	// Once the rejection is older than the interval and the check fails,
	// changed keys are still not accepted, and verified keys GitHub still
	// lists stay.
	if _, err := opts.Cache.Write("alice", []string{"ssh-ed25519 VICTIM github:octocat id=1"}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Hour)
	opts.Fetcher = fakeFetcher{"octocat": []string{"ssh-ed25519 VICTIM", "ssh-ed25519 ATTACKER"}}
	ids.users["octocat"] = github.ErrRateLimited
	if err := Run(context.Background(), opts); err == nil {
		t.Fatal("Run = nil, want rate limit error")
	}
	if got, want := read(t, opts.Cache, "alice"), "ssh-ed25519 VICTIM github:octocat id=1 expires=2999-01-01T00:00:00Z\n"; got != want {
		t.Errorf("alice = %q, want %q", got, want)
	}
}

func TestRunRepinDropsOldAccountKeys(t *testing.T) {
	// Re-pinned from account 1 to 2; the key fetch fails. Keys accepted for
	// account 1 must not survive as an outage fallback; keys accepted before
	// pinning and keys for account 2 are kept.
	opts, _ := pinnedSetup(t, "alice octocat id=2\n")
	if _, err := opts.Cache.Write("alice", []string{
		"ssh-ed25519 OLDACCOUNT github:octocat id=1",
		"ssh-ed25519 NEWACCOUNT github:octocat id=2",
		"ssh-ed25519 PREPIN github:octocat",
	}); err != nil {
		t.Fatal(err)
	}
	opts.Fetcher = fakeFetcher{"octocat": errors.New("timeout")}
	opts.IDChecker = &fakeIDs{users: map[string]any{"octocat": int64(2)}}
	if err := Run(context.Background(), opts); err == nil {
		t.Fatal("Run = nil, want fetch error")
	}
	want := "ssh-ed25519 NEWACCOUNT github:octocat id=2\nssh-ed25519 PREPIN github:octocat\n"
	if got := read(t, opts.Cache, "alice"); got != want {
		t.Errorf("alice = %q, want %q", got, want)
	}
}

func TestRunMismatchReportedDespiteKeys404(t *testing.T) {
	now := time.Date(2025, 6, 30, 12, 0, 0, 0, time.UTC)
	opts, _ := pinnedSetup(t, "alice octocat id=1\n")
	opts.Now = func() time.Time { return now }
	opts.Fetcher = fakeFetcher{"octocat": []string{"ssh-ed25519 ATTACKER"}}
	opts.IDChecker = &fakeIDs{users: map[string]any{"octocat": int64(666)}}
	if err := Run(context.Background(), opts); err == nil {
		t.Fatal("Run = nil, want mismatch error")
	}
	// The new owner removes their keys; the keys endpoint now says 404.
	now = now.Add(15 * time.Minute)
	opts.Fetcher = fakeFetcher{}
	if err := Run(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "pinned to 1") {
		t.Errorf("Run err = %v, want mismatch still reported", err)
	}
}

func TestRunTransportFailureStopsRequests(t *testing.T) {
	opts, _ := pinnedSetup(t, "a u1 id=1\nb u2 id=2\n")
	opts.Fetcher = fakeFetcher{"u1": []string{"k1"}, "u2": []string{"k2"}}
	ids := &fakeIDs{users: map[string]any{"u1": &url.Error{Op: "Get", URL: "https://api.github.com/users/u1", Err: errors.New("i/o timeout")}, "u2": int64(2)}}
	opts.IDChecker = ids
	if err := Run(context.Background(), opts); err == nil {
		t.Fatal("Run = nil, want error")
	}
	if len(ids.calls) != 1 {
		t.Errorf("calls = %q, want requests to stop after a transport failure", ids.calls)
	}
}

func TestRunPerUserFailureDoesNotBlockOthers(t *testing.T) {
	opts, _ := pinnedSetup(t, "a u1 id=1\nb u2 id=2\n")
	opts.Fetcher = fakeFetcher{"u1": []string{"k1"}, "u2": []string{"k2"}}
	ids := &fakeIDs{users: map[string]any{"u1": errors.New("unexpected HTTP status 500 Internal Server Error"), "u2": int64(2)}}
	opts.IDChecker = ids
	if err := Run(context.Background(), opts); err == nil {
		t.Fatal("Run = nil, want error for u1")
	}
	if got, want := read(t, opts.Cache, "b"), "k2 github:u2 id=2\n"; got != want {
		t.Errorf("b = %q, want %q", got, want)
	}
}

func TestRunCheckFailureDoesNotRestoreRemovedKey(t *testing.T) {
	// The owner removed a compromised key from GitHub. Their remaining key
	// list differs from the cache, forcing a check that is rate-limited:
	// the removed key must not be kept.
	opts, _ := pinnedSetup(t, "alice octocat id=1\n")
	if _, err := opts.Cache.Write("alice", []string{"ssh-ed25519 KEEP github:octocat id=1", "ssh-ed25519 LEAKED github:octocat id=1"}); err != nil {
		t.Fatal(err)
	}
	opts.Fetcher = fakeFetcher{"octocat": []string{"ssh-ed25519 KEEP"}}
	opts.IDChecker = &fakeIDs{users: map[string]any{"octocat": github.ErrRateLimited}}
	if err := Run(context.Background(), opts); err == nil {
		t.Fatal("Run = nil, want rate limit error")
	}
	if got, want := read(t, opts.Cache, "alice"), "ssh-ed25519 KEEP github:octocat id=1\n"; got != want {
		t.Errorf("alice = %q, want %q", got, want)
	}
}

func TestRunOverdueCheckWithoutKeys(t *testing.T) {
	// The pinned account was renamed: its old name has no keys (404). The
	// hourly check still runs and points at the new name.
	opts, logs := pinnedSetup(t, "alice octocat id=1\n")
	opts.Fetcher = fakeFetcher{}
	ids := &fakeIDs{users: map[string]any{}, renamed: map[int64]string{1: "octo-new"}}
	opts.IDChecker = ids
	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if len(ids.calls) != 1 {
		t.Errorf("calls = %q, want an overdue check", ids.calls)
	}
	if !strings.Contains(logs.String(), "sudo gh-sks add alice octo-new && sudo gh-sks remove alice octocat") {
		t.Errorf("no rename hint:\n%s", logs)
	}
}

func TestRunRepinChecksAtOnce(t *testing.T) {
	opts, _ := pinnedSetup(t, "alice octocat id=1\n")
	opts.Fetcher = fakeFetcher{"octocat": []string{"ssh-ed25519 NEWOWNER"}}
	ids := &fakeIDs{users: map[string]any{"octocat": int64(666)}}
	opts.IDChecker = ids
	if err := Run(context.Background(), opts); err == nil {
		t.Fatal("Run = nil, want mismatch")
	}
	// The admin accepts the new account; the cached rejection was for the
	// old pin, so it is not reused.
	if err := os.WriteFile(opts.ConfigPath, []byte("alice octocat id=666\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if len(ids.calls) != 2 {
		t.Errorf("calls = %q, want a fresh check after the repin", ids.calls)
	}
	if got, want := read(t, opts.Cache, "alice"), "ssh-ed25519 NEWOWNER github:octocat id=666\n"; got != want {
		t.Errorf("alice = %q, want %q", got, want)
	}
}

func TestRunRepinnedMidSyncIsUnverified(t *testing.T) {
	// Keys are fetched for pin 1; meanwhile the name moves to account 2 and
	// the admin re-pins to 2. Keys fetched for the old pin must not be
	// stored under the new one.
	opts, _ := pinnedSetup(t, "alice octocat id=1\n")
	opts.CacheLockPath = filepath.Join(filepath.Dir(opts.ConfigPath), "cache.lock")
	opts.Fetcher = configChangingFetcher{fakeFetcher{"octocat": []string{"ssh-ed25519 OLD"}}, func() {
		if err := os.WriteFile(opts.ConfigPath, []byte("alice octocat id=2\n"), 0o644); err != nil {
			t.Error(err)
		}
	}}
	opts.IDChecker = &fakeIDs{users: map[string]any{"octocat": int64(2)}}
	if err := Run(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "pin changed during sync") {
		t.Errorf("Run err = %v, want pin change reported", err)
	}
	if got := read(t, opts.Cache, "alice"); got != "" {
		t.Errorf("alice = %q, want nothing stored", got)
	}
}

func TestRunRepinnedMidSyncIgnoresOldCheck(t *testing.T) {
	// The lookup confirms the old pin 1 while the admin re-pins to 2. That
	// result says nothing about pin 2: it must not be reported as a
	// mismatch, and cached keys accepted for account 2 stay.
	opts, logs := pinnedSetup(t, "alice octocat id=1\n")
	opts.CacheLockPath = filepath.Join(filepath.Dir(opts.ConfigPath), "cache.lock")
	if _, err := opts.Cache.Write("alice", []string{"ssh-ed25519 KEY github:octocat id=2"}); err != nil {
		t.Fatal(err)
	}
	opts.Fetcher = configChangingFetcher{fakeFetcher{"octocat": []string{"ssh-ed25519 KEY"}}, func() {
		if err := os.WriteFile(opts.ConfigPath, []byte("alice octocat id=2\n"), 0o644); err != nil {
			t.Error(err)
		}
	}}
	opts.IDChecker = &fakeIDs{users: map[string]any{"octocat": int64(1)}}
	if err := Run(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "pin changed during sync") {
		t.Errorf("Run err = %v, want pin change reported", err)
	}
	if strings.Contains(logs.String(), "different account") {
		t.Errorf("old pin's check reported as a mismatch:\n%s", logs)
	}
	if got := read(t, opts.Cache, "alice"); got != "ssh-ed25519 KEY github:octocat id=2\n" {
		t.Errorf("alice = %q, want key accepted for account 2 kept", got)
	}
}

func TestRunChecksOldestFirst(t *testing.T) {
	now := time.Date(2025, 6, 30, 12, 0, 0, 0, time.UTC)
	opts, _ := pinnedSetup(t, "a aaa id=1\nb bbb id=2\nc ccc id=3\n")
	opts.Now = func() time.Time { return now }
	state := map[string]idRecord{
		"aaa": {ID: 1, Checked: now.Add(-90 * time.Minute)},
		"bbb": {ID: 2, Checked: now.Add(-3 * time.Hour)},
	}
	if err := saveIDState(opts.IDStatePath, state, -1, -1); err != nil {
		t.Fatal(err)
	}
	opts.Fetcher = fakeFetcher{"aaa": []string{"k1"}, "bbb": []string{"k2"}, "ccc": []string{"k3"}}
	ids := &fakeIDs{users: map[string]any{"aaa": int64(1), "bbb": int64(2), "ccc": int64(3)}}
	opts.IDChecker = ids
	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, c := range ids.calls {
		order = append(order, strings.Fields(c)[0])
	}
	if strings.Join(order, ",") != "ccc,bbb,aaa" {
		t.Errorf("order = %v, want never-checked, then oldest", order)
	}
}

func TestRunPinnedMidSyncReportsFailure(t *testing.T) {
	opts, _ := pinnedSetup(t, "alice octocat\n")
	opts.CacheLockPath = filepath.Join(filepath.Dir(opts.ConfigPath), "cache.lock")
	// Pin the mapping while its keys are being fetched.
	opts.Fetcher = configChangingFetcher{fakeFetcher{"octocat": []string{"ssh-ed25519 A"}}, func() {
		if err := os.WriteFile(opts.ConfigPath, []byte("alice octocat id=1\n"), 0o644); err != nil {
			t.Error(err)
		}
	}}
	opts.IDChecker = &fakeIDs{users: map[string]any{"octocat": int64(1)}}
	if err := Run(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "not checked yet") {
		t.Errorf("Run err = %v, want unchecked pin reported", err)
	}
	if got := read(t, opts.Cache, "alice"); got != "" {
		t.Errorf("alice = %q, want no unverified keys", got)
	}
}

type configChangingFetcher struct {
	fakeFetcher
	hook func()
}

func (h configChangingFetcher) Keys(ctx context.Context, user string) ([]string, error) {
	h.hook()
	return h.fakeFetcher.Keys(ctx, user)
}

func TestRunPinnedNotFound(t *testing.T) {
	opts, logs := pinnedSetup(t, "alice octocat id=1 expires=2999-01-01T00:00:00Z\n")
	if _, err := opts.Cache.Write("alice", []string{"ssh-ed25519 OLD github:octocat"}); err != nil {
		t.Fatal(err)
	}
	// The keys endpoint lags behind; the API already reports the name gone.
	opts.Fetcher = fakeFetcher{"octocat": []string{"ssh-ed25519 A"}}
	opts.IDChecker = &fakeIDs{users: map[string]any{}, renamed: map[int64]string{1: "OctoCat-New"}}
	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if got := read(t, opts.Cache, "alice"); got != "" {
		t.Errorf("alice = %q, want removed", got)
	}
	want := "sudo gh-sks add alice octocat-new --expires 2999-01-01T00:00:00Z && sudo gh-sks remove alice octocat"
	if !strings.Contains(logs.String(), want) {
		t.Errorf("logs missing rename hint %q:\n%s", want, logs)
	}
}

func TestRunPinnedTransientKeepsCachedKeys(t *testing.T) {
	for _, idErr := range []error{github.ErrRateLimited, errors.New("connection reset")} {
		t.Run(idErr.Error(), func(t *testing.T) {
			opts, _ := pinnedSetup(t, "alice octocat id=1\nalice defunkt id=2\n")
			if _, err := opts.Cache.Write("alice", []string{"ssh-ed25519 CACHED github:octocat"}); err != nil {
				t.Fatal(err)
			}
			// Keys fetch fine, but the ID cannot be checked: new keys must
			// not be accepted and cached ones must not be removed.
			opts.Fetcher = fakeFetcher{"octocat": []string{"ssh-ed25519 CACHED", "ssh-ed25519 NEW"}, "defunkt": []string{"ssh-rsa NEWD"}}
			opts.IDChecker = &fakeIDs{users: map[string]any{"octocat": idErr, "defunkt": idErr}}
			if err := Run(context.Background(), opts); err == nil {
				t.Fatal("Run = nil, want ID check error")
			}
			if got, want := read(t, opts.Cache, "alice"), "ssh-ed25519 CACHED github:octocat\n"; got != want {
				t.Errorf("alice = %q, want %q", got, want)
			}
		})
	}
}

func TestRunRateLimitStopsRequests(t *testing.T) {
	opts, _ := pinnedSetup(t, "a u1 id=1\nb u2 id=2\nc u3 id=3\n")
	opts.Fetcher = fakeFetcher{"u1": []string{"k1"}, "u2": []string{"k2"}, "u3": []string{"k3"}}
	ids := &fakeIDs{users: map[string]any{"u1": github.ErrRateLimited, "u2": int64(2), "u3": int64(3)}}
	opts.IDChecker = ids
	if err := Run(context.Background(), opts); err == nil {
		t.Fatal("Run = nil, want rate limit error")
	}
	if len(ids.calls) != 1 {
		t.Errorf("calls = %q, want only the first before the rate limit", ids.calls)
	}
	for _, u := range []string{"a", "b", "c"} {
		if got := read(t, opts.Cache, u); got != "" {
			t.Errorf("%s = %q, want nothing accepted while unverified", u, got)
		}
	}
}

func TestRunIDCheckInterval(t *testing.T) {
	now := time.Date(2025, 6, 30, 12, 0, 0, 0, time.UTC)
	opts, _ := pinnedSetup(t, "alice octocat id=1\n")
	opts.Now = func() time.Time { return now }
	opts.Fetcher = fakeFetcher{"octocat": []string{"ssh-ed25519 A"}}
	ids := &fakeIDs{users: map[string]any{"octocat": int64(1)}}
	opts.IDChecker = ids

	run := func() {
		t.Helper()
		if err := Run(context.Background(), opts); err != nil {
			t.Fatal(err)
		}
	}
	run()
	now = now.Add(59 * time.Minute)
	run()
	if len(ids.calls) != 1 || ids.calls[0] != "octocat " {
		t.Fatalf("calls = %q, want one unconditional call", ids.calls)
	}
	now = now.Add(time.Minute)
	run()
	if len(ids.calls) != 2 || ids.calls[1] != `octocat "octocat-1"` {
		t.Fatalf("calls = %q, want a conditional re-check", ids.calls)
	}
	// After the interval, a failed re-check does not reuse the old result.
	now = now.Add(time.Hour)
	ids.users["octocat"] = github.ErrRateLimited
	opts.Fetcher = fakeFetcher{"octocat": []string{"ssh-ed25519 A", "ssh-ed25519 B"}}
	if err := Run(context.Background(), opts); err == nil {
		t.Fatal("Run = nil, want rate limit error")
	}
	if got, want := read(t, opts.Cache, "alice"), "ssh-ed25519 A github:octocat id=1\n"; got != want {
		t.Errorf("alice = %q, want cached %q kept and new key refused", got, want)
	}
}

func TestRunUnpinnedStillWorks(t *testing.T) {
	opts, logs := pinnedSetup(t, "alice octocat\n")
	opts.Fetcher = fakeFetcher{"octocat": []string{"ssh-ed25519 A"}}
	ids := &fakeIDs{}
	opts.IDChecker = ids
	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if got, want := read(t, opts.Cache, "alice"), "ssh-ed25519 A github:octocat\n"; got != want {
		t.Errorf("alice = %q, want %q", got, want)
	}
	if len(ids.calls) != 0 {
		t.Errorf("API calls for unpinned mapping: %q", ids.calls)
	}
	if !strings.Contains(logs.String(), "not pinned") {
		t.Errorf("no unpinned warning:\n%s", logs)
	}
	if b, _ := os.ReadFile(opts.ConfigPath); string(b) != "alice octocat\n" {
		t.Errorf("config rewritten: %q", b)
	}
}

func TestRunConflictingPins(t *testing.T) {
	opts, _ := pinnedSetup(t, "alice octocat id=1\nalice octocat id=2\n")
	opts.Fetcher = fakeFetcher{"octocat": []string{"ssh-ed25519 A"}}
	opts.IDChecker = &fakeIDs{users: map[string]any{"octocat": int64(1)}}
	if err := Run(context.Background(), opts); err == nil {
		t.Fatal("Run = nil, want conflict error")
	}
	if got := read(t, opts.Cache, "alice"); got != "" {
		t.Errorf("alice = %q, want nothing", got)
	}
}

func TestRunDryRunKeepsIDState(t *testing.T) {
	opts, _ := pinnedSetup(t, "alice octocat id=1\n")
	opts.DryRun = true
	opts.Fetcher = fakeFetcher{"octocat": []string{"ssh-ed25519 A"}}
	opts.IDChecker = &fakeIDs{users: map[string]any{"octocat": int64(1)}}
	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(opts.IDStatePath); !os.IsNotExist(err) {
		t.Errorf("state file written in dry-run: %v", err)
	}
}

func TestRunMixedPinsStillForceCheck(t *testing.T) {
	// alice and bob pin the same name to different accounts. A recent check
	// found account 1 (rejecting bob's pin). The name then changes hands:
	// alice's changed keys must get a fresh check, not the cached result.
	now := time.Date(2025, 6, 30, 12, 0, 0, 0, time.UTC)
	opts, _ := pinnedSetup(t, "alice octocat id=1\nbob octocat id=2\n")
	opts.Now = func() time.Time { return now }
	opts.Fetcher = fakeFetcher{"octocat": []string{"ssh-ed25519 ONE"}}
	ids := &fakeIDs{users: map[string]any{"octocat": int64(1)}}
	opts.IDChecker = ids
	if err := Run(context.Background(), opts); err == nil {
		t.Fatal("Run = nil, want mismatch for bob")
	}
	now = now.Add(15 * time.Minute)
	opts.Fetcher = fakeFetcher{"octocat": []string{"ssh-ed25519 ATTACKER"}}
	ids.users["octocat"] = int64(666)
	if err := Run(context.Background(), opts); err == nil {
		t.Fatal("Run = nil, want mismatch")
	}
	if len(ids.calls) != 2 {
		t.Errorf("calls = %q, want a forced re-check", ids.calls)
	}
	if got := read(t, opts.Cache, "alice"); strings.Contains(got, "ATTACKER") {
		t.Errorf("alice = %q, takeover keys accepted", got)
	}
}

func TestRunNotFoundResetsFailureCount(t *testing.T) {
	opts, _ := pinnedSetup(t, "a u1 id=1\nb u2 id=2\nc u3 id=3\nd u4 id=4\ne u5 id=5\nf u6 id=6\n")
	keys := fakeFetcher{}
	for _, u := range []string{"u1", "u2", "u3", "u4", "u5", "u6"} {
		keys[u] = []string{"k" + u}
	}
	opts.Fetcher = keys
	bad := errors.New("unexpected HTTP status 500")
	ids := &fakeIDs{users: map[string]any{"u1": bad, "u3": bad, "u5": bad, "u6": int64(6)}} // u2, u4: 404
	opts.IDChecker = ids
	_ = Run(context.Background(), opts)
	if len(ids.calls) != 6 {
		t.Errorf("calls = %q, want all six checked (no three failures in a row)", ids.calls)
	}
}

func TestRunRejectedPinDoesNotForceChecks(t *testing.T) {
	// bob's pin is rejected, so his cache stays empty; alice's verified keys
	// are unchanged. Neither needs a request within the interval.
	now := time.Date(2025, 6, 30, 12, 0, 0, 0, time.UTC)
	opts, _ := pinnedSetup(t, "alice octocat id=1\nbob octocat id=2\n")
	opts.Now = func() time.Time { return now }
	opts.Fetcher = fakeFetcher{"octocat": []string{"ssh-ed25519 ONE"}}
	ids := &fakeIDs{users: map[string]any{"octocat": int64(1)}}
	opts.IDChecker = ids
	_ = Run(context.Background(), opts)
	now = now.Add(15 * time.Minute)
	_ = Run(context.Background(), opts)
	if len(ids.calls) != 1 {
		t.Errorf("calls = %q, want one check per interval", ids.calls)
	}
	if got, want := read(t, opts.Cache, "alice"), "ssh-ed25519 ONE github:octocat id=1\n"; got != want {
		t.Errorf("alice = %q, want %q", got, want)
	}
}

func TestRunExpiredPinStillAppliesToDuplicate(t *testing.T) {
	// The pinned line expired; a permanent unpinned duplicate remains. The
	// name has changed hands: the duplicate must still be held to the pin.
	now := time.Date(2025, 6, 30, 12, 0, 0, 0, time.UTC)
	opts, _ := pinnedSetup(t, "alice octocat id=1 expires=2025-06-01T00:00:00Z\nalice octocat\n")
	opts.Now = func() time.Time { return now }
	opts.Fetcher = fakeFetcher{"octocat": []string{"ssh-ed25519 NEWOWNER"}}
	opts.IDChecker = &fakeIDs{users: map[string]any{"octocat": int64(666)}}
	if err := Run(context.Background(), opts); err == nil {
		t.Fatal("Run = nil, want mismatch")
	}
	if got := read(t, opts.Cache, "alice"); got != "" {
		t.Errorf("alice = %q, want new owner refused", got)
	}
}

func TestRunRenameHintSkipsCurrentName(t *testing.T) {
	// alice's mapping still uses the old name of account 1, which bob's
	// mapping already uses under its new name. Only alice needs updating.
	opts, logs := pinnedSetup(t, "alice oldname id=1\nbob newname id=1\n")
	opts.Fetcher = fakeFetcher{"newname": []string{"ssh-ed25519 K"}}
	opts.IDChecker = &fakeIDs{users: map[string]any{"newname": int64(1)}, renamed: map[int64]string{1: "newname"}}
	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(logs.String(), "was renamed"); n != 1 || !strings.Contains(logs.String(), "sudo gh-sks remove alice oldname") {
		t.Errorf("want one rename hint, for alice:\n%s", logs)
	}
}

func TestRunRepinRechecksKeylessRecord(t *testing.T) {
	// A recent check found account 1. The mapping is then re-pinned to 2
	// while the keys endpoint is down: the old result must not be reported
	// as a mismatch for the new pin.
	now := time.Date(2025, 6, 30, 12, 0, 0, 0, time.UTC)
	opts, logs := pinnedSetup(t, "alice octocat id=2\n")
	opts.Now = func() time.Time { return now }
	state := map[string]idRecord{"octocat": {ID: 1, Checked: now.Add(-time.Minute), Pins: []int64{1}}}
	if err := saveIDState(opts.IDStatePath, state, -1, -1); err != nil {
		t.Fatal(err)
	}
	if _, err := opts.Cache.Write("alice", []string{"ssh-ed25519 KEY github:octocat id=2"}); err != nil {
		t.Fatal(err)
	}
	opts.Fetcher = fakeFetcher{"octocat": errors.New("boom")}
	ids := &fakeIDs{users: map[string]any{"octocat": int64(2)}}
	opts.IDChecker = ids
	_ = Run(context.Background(), opts)
	if len(ids.calls) != 1 {
		t.Errorf("calls = %q, want a fresh check for the new pin", ids.calls)
	}
	if strings.Contains(logs.String(), "different account") {
		t.Errorf("stale check reported as a mismatch:\n%s", logs)
	}
	if got := read(t, opts.Cache, "alice"); got != "ssh-ed25519 KEY github:octocat id=2\n" {
		t.Errorf("alice = %q, want cached key kept", got)
	}
}

func TestRunRenameLookupsStopAfterFailures(t *testing.T) {
	// Every pinned name is gone and /user/<id> keeps failing: the rename
	// lookups stop after a few failed responses.
	var cfg strings.Builder
	for i := 1; i <= 10; i++ {
		fmt.Fprintf(&cfg, "alice gone%d id=%d\n", i, i)
	}
	opts, _ := pinnedSetup(t, cfg.String())
	opts.Fetcher = fakeFetcher{}
	ids := &fakeIDs{users: map[string]any{}, byIDErr: errors.New("502 bad gateway")}
	opts.IDChecker = ids
	_ = Run(context.Background(), opts)
	if ids.byID != maxResponseFailures {
		t.Errorf("UserByID calls = %d, want %d", ids.byID, maxResponseFailures)
	}
}

func TestRunRenewedDuringSyncIsUnverified(t *testing.T) {
	// bob's grant for account 2 has expired, so this run checks octocat
	// only for alice's pin 1. A recent record says account 2 holds the
	// name, which only rejects alice. bob is renewed while keys are being
	// fetched: the reused record must not authorize the fetched keys for
	// him without a fresh check.
	now := time.Date(2025, 6, 30, 12, 0, 0, 0, time.UTC)
	cfg := "alice octocat id=1\nbob octocat id=2 expires=2025-06-30T11:00:00Z\n"
	opts, _ := pinnedSetup(t, cfg)
	opts.Now = func() time.Time { return now }
	opts.CacheLockPath = filepath.Join(filepath.Dir(opts.ConfigPath), "cache.lock")
	state := map[string]idRecord{"octocat": {ID: 2, Checked: now.Add(-time.Minute), ETag: `"octocat-2"`, Pins: []int64{1}}}
	if err := saveIDState(opts.IDStatePath, state, -1, -1); err != nil {
		t.Fatal(err)
	}
	opts.Fetcher = configChangingFetcher{fakeFetcher{"octocat": []string{"ssh-ed25519 TAKEOVER"}}, func() {
		renewed := "alice octocat id=1\nbob octocat id=2 expires=2025-07-30T11:00:00Z\n"
		if err := os.WriteFile(opts.ConfigPath, []byte(renewed), 0o644); err != nil {
			t.Error(err)
		}
	}}
	opts.IDChecker = &fakeIDs{users: map[string]any{"octocat": int64(2)}}
	_ = Run(context.Background(), opts)
	if got := read(t, opts.Cache, "bob"); got != "" {
		t.Errorf("bob = %q, want no keys accepted without a fresh check", got)
	}
}

func TestRunRepinnedMidSyncDropsKeysGitHubNoLongerLists(t *testing.T) {
	// Re-pinned during the sync while GitHub lists no keys at all: the
	// cached key accepted for the new pin is revoked, not kept.
	opts, _ := pinnedSetup(t, "alice octocat id=1\n")
	opts.CacheLockPath = filepath.Join(filepath.Dir(opts.ConfigPath), "cache.lock")
	if _, err := opts.Cache.Write("alice", []string{"ssh-ed25519 KEY github:octocat id=2"}); err != nil {
		t.Fatal(err)
	}
	opts.Fetcher = configChangingFetcher{fakeFetcher{"octocat": []string(nil)}, func() { // as the real client returns
		if err := os.WriteFile(opts.ConfigPath, []byte("alice octocat id=2\n"), 0o644); err != nil {
			t.Error(err)
		}
	}}
	opts.IDChecker = &fakeIDs{users: map[string]any{"octocat": int64(1)}}
	_ = Run(context.Background(), opts)
	if got := read(t, opts.Cache, "alice"); got != "" {
		t.Errorf("alice = %q, want the removed key revoked", got)
	}
}

func TestRunFailingNamesDoNotStarveOthers(t *testing.T) {
	// Three never-checked names always fail. A later sync must reach the
	// fourth name instead of retrying the same three first.
	now := time.Date(2025, 6, 30, 12, 0, 0, 0, time.UTC)
	opts, _ := pinnedSetup(t, "a bad1 id=1\nb bad2 id=2\nc bad3 id=3\nd good id=4\n")
	opts.Now = func() time.Time { return now }
	opts.Fetcher = fakeFetcher{"bad1": []string{"k1"}, "bad2": []string{"k2"}, "bad3": []string{"k3"}, "good": []string{"k4"}}
	bad := errors.New("502 bad gateway")
	ids := &fakeIDs{users: map[string]any{"bad1": bad, "bad2": bad, "bad3": bad, "good": int64(4)}}
	opts.IDChecker = ids
	_ = Run(context.Background(), opts)
	now = now.Add(15 * time.Minute)
	_ = Run(context.Background(), opts)
	if got := read(t, opts.Cache, "d"); got != "k4 github:good id=4\n" {
		t.Errorf("d = %q, want good checked on the second sync; calls %q", got, ids.calls)
	}
}

func TestRunLogsFailedRenameLookups(t *testing.T) {
	opts, logs := pinnedSetup(t, "alice octocat id=1\n")
	opts.Fetcher = fakeFetcher{}
	opts.IDChecker = &fakeIDs{users: map[string]any{}, byIDErr: errors.New("502 bad gateway")}
	_ = Run(context.Background(), opts)
	if !strings.Contains(logs.String(), "Could not look up the current name") || !strings.Contains(logs.String(), "github_id=1") {
		t.Errorf("failed rename lookup not logged:\n%s", logs)
	}
}

func TestRunRenameHintWhenNewNameAlreadyMapped(t *testing.T) {
	// alice already has a permanent mapping for the new name; the hint must
	// not re-add it with the old mapping's expiration.
	opts, logs := pinnedSetup(t, "alice oldname id=1 expires=2999-01-01T00:00:00Z\nalice newname id=1\n")
	opts.Fetcher = fakeFetcher{"newname": []string{"ssh-ed25519 K"}}
	opts.IDChecker = &fakeIDs{users: map[string]any{"newname": int64(1)}, renamed: map[int64]string{1: "newname"}}
	_ = Run(context.Background(), opts)
	if !strings.Contains(logs.String(), "already mapped under its new name") || strings.Contains(logs.String(), "gh-sks add alice newname") {
		t.Errorf("hint would overwrite the existing grant:\n%s", logs)
	}
}

func TestLoadIDStateRefusesFIFOAndOversizedFiles(t *testing.T) {
	dir := t.TempDir()
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	fifo := filepath.Join(dir, "fifo.json")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Fatal(err)
	}
	done := make(chan map[string]idRecord, 1)
	go func() { done <- loadIDState(fifo, log) }()
	select {
	case got := <-done:
		if len(got) != 0 {
			t.Errorf("fifo state = %v", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("loadIDState blocked on a FIFO")
	}
	big := filepath.Join(dir, "big.json")
	if err := os.WriteFile(big, bytes.Repeat([]byte(" "), maxIDStateSize+1), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := loadIDState(big, log); len(got) != 0 {
		t.Errorf("oversized state = %v", got)
	}
	if !strings.Contains(logs.String(), "larger than") {
		t.Errorf("oversized state not reported:\n%s", logs.String())
	}
}

func TestRunSharedFailureKeepsQueuePlace(t *testing.T) {
	// A rate limit says nothing about the username: it must not be moved
	// behind names that were never tried.
	opts, _ := pinnedSetup(t, "alice octocat id=1\n")
	opts.Fetcher = fakeFetcher{"octocat": []string{"k"}}
	opts.IDChecker = &fakeIDs{users: map[string]any{"octocat": github.ErrRateLimited}}
	_ = Run(context.Background(), opts)
	if rec := loadIDState(opts.IDStatePath, slog.New(slog.NewTextHandler(io.Discard, nil))); !rec["octocat"].Tried.IsZero() {
		t.Errorf("state = %+v, want no failed attempt recorded for a rate limit", rec)
	}
}

func TestRunRenameHintWhenNewNameMappingExpired(t *testing.T) {
	// alice's grant for the new name has expired, so it is not access to
	// keep: the hint must not tell the admin to just remove the old one.
	opts, logs := pinnedSetup(t, "alice oldname id=1\nalice newname id=1 expires=2000-01-01T00:00:00Z\n")
	opts.Fetcher = fakeFetcher{}
	opts.IDChecker = &fakeIDs{users: map[string]any{}, renamed: map[int64]string{1: "newname"}}
	_ = Run(context.Background(), opts)
	if !strings.Contains(logs.String(), "expired or pinned to another account") || strings.Contains(logs.String(), "remove the old mapping") {
		t.Errorf("want a review hint:\n%s", logs)
	}
}

func TestRunRepinnedMidSyncWith404IsNotAMismatch(t *testing.T) {
	// Re-pinned 1 -> 2 during the sync while the keys endpoint says 404 and
	// the lookup (for the old pin) found account 1. That old result must not
	// be reported as account 1 holding a name pinned to 2.
	opts, logs := pinnedSetup(t, "alice octocat id=1\n")
	opts.CacheLockPath = filepath.Join(filepath.Dir(opts.ConfigPath), "cache.lock")
	opts.Fetcher = configChangingFetcher{fakeFetcher{}, func() {
		if err := os.WriteFile(opts.ConfigPath, []byte("alice octocat id=2\n"), 0o644); err != nil {
			t.Error(err)
		}
	}}
	opts.IDChecker = &fakeIDs{users: map[string]any{"octocat": int64(1)}}
	_ = Run(context.Background(), opts)
	if strings.Contains(logs.String(), "different account") {
		t.Errorf("old pin's check reported as a mismatch:\n%s", logs)
	}
}

func TestRunRecordsWithheldKeys(t *testing.T) {
	opts, _ := pinnedSetup(t, "alice octocat id=1\nbob defunkt\n")
	opts.StatePath = filepath.Join(filepath.Dir(opts.ConfigPath), "state.json")
	opts.Fetcher = fakeFetcher{"octocat": []string{"ssh-ed25519 NEW"}, "defunkt": []string{"ssh-rsa D"}}
	opts.IDChecker = &fakeIDs{users: map[string]any{"octocat": int64(2)}}
	_ = Run(context.Background(), opts)
	st, err := syncstate.Load(opts.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	if why := st.WithheldReason("alice", "octocat"); !strings.Contains(why, "belongs to account 2") {
		t.Errorf("alice withheld = %q", why)
	}
	if why := st.WithheldReason("bob", "defunkt"); why != "" {
		t.Errorf("bob withheld = %q, want none", why)
	}
}

func TestForgetIDCheck(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ids.json")
	state := map[string]idRecord{"octocat": {ID: 2, Checked: time.Now(), Pins: []int64{1}}, "other": {ID: 3, Checked: time.Now()}}
	if err := saveIDState(path, state, -1, -1); err != nil {
		t.Fatal(err)
	}
	if err := ForgetIDCheck(path, "octocat", -1, -1); err != nil {
		t.Fatal(err)
	}
	got := loadIDState(path, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if _, ok := got["octocat"]; ok || len(got) != 1 {
		t.Errorf("state = %v, want only other", got)
	}
}

// hookIDs runs hook before answering a lookup for name.
type hookIDs struct {
	*fakeIDs
	name string
	hook func()
}

func (h hookIDs) LookupUser(ctx context.Context, name, etag string) (github.UserLookup, error) {
	if name == h.name {
		h.hook()
	}
	return h.fakeIDs.LookupUser(ctx, name, etag)
}

func TestRunKeepsCheckClearedByRepinDuringSync(t *testing.T) {
	// A recent check rejected alice's pin 1 (account 2 held octocat). While
	// this sync runs, the admin confirms account 1 with 'add --repin',
	// which clears that check. The sync must not write it back, nor report
	// the stale rejection as a mismatch.
	now := time.Date(2025, 6, 30, 12, 0, 0, 0, time.UTC)
	opts, logs := pinnedSetup(t, "alice octocat id=1\nbob other id=5\n")
	opts.Now = func() time.Time { return now }
	opts.CacheLockPath = filepath.Join(filepath.Dir(opts.ConfigPath), "cache.lock")
	state := map[string]idRecord{"octocat": {ID: 2, Checked: now.Add(-time.Minute), Pins: []int64{1}}}
	if err := saveIDState(opts.IDStatePath, state, -1, -1); err != nil {
		t.Fatal(err)
	}
	opts.Fetcher = fakeFetcher{"octocat": []string{"ssh-ed25519 A"}, "other": []string{"ssh-ed25519 B"}}
	opts.IDChecker = hookIDs{&fakeIDs{users: map[string]any{"octocat": int64(1), "other": int64(5)}}, "other", func() {
		if err := ForgetIDCheck(opts.IDStatePath, "octocat", -1, -1); err != nil {
			t.Error(err)
		}
	}}
	_ = Run(context.Background(), opts)
	if got := loadIDState(opts.IDStatePath, slog.New(slog.NewTextHandler(io.Discard, nil))); func() bool { _, ok := got["octocat"]; return ok }() {
		t.Errorf("state = %+v, want octocat's cleared check to stay cleared", got)
	}
	if strings.Contains(logs.String(), "different account") {
		t.Errorf("cleared rejection reported as a mismatch:\n%s", logs)
	}
}

func TestRunPinnedWithSourceRestriction(t *testing.T) {
	// A pinned pair with a from= restriction: accepted keys carry both,
	// a second line of the pair with another restriction shares the pin
	// and its check, and the repin hint keeps the restriction.
	opts, logs := pinnedSetup(t, "alice octocat id=1 from=10.0.0.0/8\n")
	opts.Fetcher = fakeFetcher{"octocat": []string{"ssh-ed25519 A"}}
	ids := &fakeIDs{users: map[string]any{"octocat": int64(1)}}
	opts.IDChecker = ids
	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if got, want := read(t, opts.Cache, "alice"), `from="10.0.0.0/8" ssh-ed25519 A github:octocat id=1`+"\n"; got != want {
		t.Errorf("alice = %q, want %q", got, want)
	}

	// The name changes hands: keys are dropped, and the fix keeps from=.
	opts.Fetcher = fakeFetcher{"octocat": []string{"ssh-ed25519 ATTACKER"}}
	opts.IDChecker = &fakeIDs{users: map[string]any{"octocat": int64(666)}}
	if err := Run(context.Background(), opts); err == nil {
		t.Error("Run = nil, want mismatch error")
	}
	if got := read(t, opts.Cache, "alice"); got != "" {
		t.Errorf("alice = %q, want empty", got)
	}
	if want := "sudo gh-sks add --repin alice octocat --from '10.0.0.0/8'"; !strings.Contains(logs.String(), want) {
		t.Errorf("logs missing %q:\n%s", want, logs)
	}
	if n := strings.Count(logs.String(), "now belongs to a different account"); n != 1 {
		t.Errorf("mismatch logged %d times, want 1:\n%s", n, logs)
	}
}

func TestRunPinnedPairWithMixedRestrictions(t *testing.T) {
	// Two lines of one pinned pair with different restrictions: the pair
	// is checked once, and no single add command keeps both restrictions,
	// so the hint asks for a hand edit instead of widening one.
	opts, logs := pinnedSetup(t, "alice octocat id=1 from=10.0.0.0/8\nalice octocat from=192.0.2.0/24\n")
	opts.Fetcher = fakeFetcher{"octocat": []string{"ssh-ed25519 ATTACKER"}}
	opts.IDChecker = &fakeIDs{users: map[string]any{"octocat": int64(666)}}
	if err := Run(context.Background(), opts); err == nil {
		t.Error("Run = nil, want mismatch error")
	}
	if got := read(t, opts.Cache, "alice"); got != "" {
		t.Errorf("alice = %q, want empty", got)
	}
	if n := strings.Count(logs.String(), "now belongs to a different account"); n != 1 {
		t.Errorf("mismatch logged %d times, want 1:\n%s", n, logs)
	}
	if strings.Contains(logs.String(), "add --repin") || !strings.Contains(logs.String(), "edit the mapping file by hand") {
		t.Errorf("hint should ask for a hand edit:\n%s", logs)
	}
}
