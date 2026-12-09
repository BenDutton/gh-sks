//go:build unix

package status

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/BenDutton/gh-sks/internal/keycache"
	"github.com/BenDutton/gh-sks/internal/setup"
	"github.com/BenDutton/gh-sks/internal/syncstate"
)

var now = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

type fixture struct {
	opts    Options
	timer   string
	service string
	sshdT   map[string]string // linux user -> sshd -T output
	sysErr  error
}

func newFixture(t *testing.T, config string) *fixture {
	t.Helper()
	dir := t.TempDir()
	p := setup.Paths{
		Binary:     "/usr/local/bin/gh-sks",
		ConfigFile: filepath.Join(dir, "users"),
		CacheDir:   filepath.Join(dir, "keys"),
		StateFile:  filepath.Join(dir, "status.json"),
		SSHDConfig: filepath.Join(dir, "sshd_config"),
		SSHDDropIn: filepath.Join(dir, "10-gh-sks.conf"),
	}
	write(t, p.ConfigFile, config)
	write(t, p.SSHDConfig, "Include /etc/ssh/sshd_config.d/*.conf\n")
	write(t, p.SSHDDropIn, setup.SSHDDropIn(p.Binary))
	if err := os.MkdirAll(p.CacheDir, 0o755); err != nil {
		t.Fatal(err)
	}

	good := "authorizedkeyscommand /usr/local/bin/gh-sks keys %u\nauthorizedkeyscommanduser gh-sks\n"
	f := &fixture{
		timer:   "LoadState=loaded\nUnitFileState=enabled\nActiveState=active\nLastTriggerUSec=Mon 2026-06-01 11:50:00 UTC\nNextElapseUSecRealtime=\nNextElapseUSecMonotonic=2d 3h 10min 0.5s\n",
		service: "Result=success\n",
		sshdT:   map[string]string{"alice": good, "bob": good, "root": good},
	}
	f.opts = Options{
		Paths:       p,
		IsRoot:      true,
		SSHD:        "sshd",
		Now:         func() time.Time { return now },
		LookupUser:  func(string) error { return nil },
		CheckBinary: func(string) []string { return nil },
		Uptime:      func() (time.Duration, error) { return 51 * time.Hour, nil },
		ServiceAccount: func() (*Account, error) {
			return &Account{Name: "gh-sks", UID: os.Getuid(), GIDs: []int{os.Getgid()}}, nil
		},
		RunOutput: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if f.sysErr != nil {
				return nil, f.sysErr
			}
			switch {
			case name == "systemctl" && args[1] == "gh-sks.timer":
				return []byte(f.timer), nil
			case name == "systemctl" && args[1] == "gh-sks.service":
				return []byte(f.service), nil
			case name == "sshd":
				u := strings.TrimPrefix(strings.Split(args[2], ",")[0], "user=")
				return []byte(f.sshdT[u]), nil
			}
			return nil, errors.New("unexpected command " + name)
		},
	}
	return f
}

func write(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) cache(t *testing.T, linuxUser, data string) {
	write(t, filepath.Join(f.opts.Paths.CacheDir, linuxUser), data)
}

func (f *fixture) state(t *testing.T, st *syncstate.State) {
	t.Helper()
	if err := syncstate.Save(f.opts.Paths.StateFile, st, -1, -1); err != nil {
		t.Fatal(err)
	}
}

func at(d time.Duration) *time.Time {
	t := now.Add(-d)
	return &t
}

func synced(d time.Duration, users map[string]*syncstate.User, errs ...string) *syncstate.State {
	return &syncstate.State{
		LastRun:           &syncstate.Run{Started: *at(d), Finished: *at(d), Errors: errs},
		LastSuccessfulRun: at(d),
		Users:             users,
	}
}

func ok(d time.Duration, keys int) *syncstate.User {
	return &syncstate.User{Result: syncstate.ResultOK, LastAttempt: *at(d), LastSuccess: at(d), Keys: keys}
}

func render(t *testing.T, r *Report) string {
	t.Helper()
	var b bytes.Buffer
	if err := r.Write(&b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func assertProblem(t *testing.T, r *Report, substr string) {
	t.Helper()
	for _, p := range r.Problems {
		if strings.Contains(p, substr) {
			return
		}
	}
	t.Errorf("no problem containing %q in %q", substr, r.Problems)
}

func findMapping(t *testing.T, r *Report, gh string) Mapping {
	t.Helper()
	for _, m := range r.Mappings {
		if m.GitHubUser == gh {
			return m
		}
	}
	t.Fatalf("mapping for %s not reported", gh)
	return Mapping{}
}

func TestHealthy(t *testing.T) {
	f := newFixture(t, "alice octocat\nalice defunkt\nbob octocat\n")
	f.cache(t, "alice", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFWa6tCCZNV5XTkJcYzdBavUlXLoT+VVkO7zGoigj9/9 github:octocat\nssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCEiwd5/0FfCvTqFN+d0dPCmsQdg2x4CIlsTroZxRrECkOcr15h7IjDB8fWGRlSKUEuqnP7Kl6iDSPMhqnY+GoPhIsHef9BXwr06hTfndHTwprEHYNseAiJbE66GcUaxApDnK9eYeyIwwfH1hkZUilBLqpz+ypeog0jzIap2PhqD4SLB3n/QV8K9OoU353R08KaxB2DbHgIiWxOuhnFGsQKQ5yvXmHsiMMHx9YZGVIpQS6qc/sqXqINI8yGqdj4ag+Eiwd5/0FfCvTqFN+d0dPCmsQdg2x4CIlsTroZxRrECkOcr15h7IjDB8fWGRlSKUEuqnP7Kl6iDSPMhqnY+GoP github:defunkt\n")
	f.cache(t, "bob", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFWa6tCCZNV5XTkJcYzdBavUlXLoT+VVkO7zGoigj9/9 github:octocat\n")
	f.state(t, synced(5*time.Minute, map[string]*syncstate.User{
		"octocat": ok(5*time.Minute, 1),
		"defunkt": ok(5*time.Minute, 1),
	}))

	r := Check(context.Background(), f.opts)
	if !r.Healthy() || len(r.Unchecked) != 0 {
		t.Fatalf("problems = %q, unchecked = %q", r.Problems, r.Unchecked)
	}
	out := render(t, r)
	for _, want := range []string{"5m ago", "(in 10m)", "Effective config uses gh-sks for: alice, bob", "No problems found."} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

// GitHub outages leave the cache untouched, so status must report how old
// the cached keys really are from recorded fetch times.
func TestGitHubUnreachableKeepsCachedKeysButFlagsStaleness(t *testing.T) {
	f := newFixture(t, "alice octocat\n")
	f.cache(t, "alice", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFWa6tCCZNV5XTkJcYzdBavUlXLoT+VVkO7zGoigj9/9 github:octocat\n")
	st := synced(5*time.Minute, map[string]*syncstate.User{
		"octocat": {Result: syncstate.ResultError, LastAttempt: *at(5 * time.Minute), LastSuccess: at(3 * time.Hour), Error: "dial tcp: i/o timeout"},
	}, "github octocat: dial tcp: i/o timeout")
	st.LastSuccessfulRun = at(3 * time.Hour)
	f.state(t, st)
	// Touch the cache file now so a check based on mtime would look fresh.
	if err := os.Chtimes(filepath.Join(f.opts.Paths.CacheDir, "alice"), now, now); err != nil {
		t.Fatal(err)
	}

	r := Check(context.Background(), f.opts)
	m := findMapping(t, r, "octocat")
	if m.Status != "failed (stale)" || m.CachedKeys != 1 || !m.LastSuccess.Equal(*at(3 * time.Hour)) {
		t.Errorf("mapping = %+v", m)
	}
	assertProblem(t, r, "alice <- octocat: last fetch failed (dial tcp: i/o timeout); 1 cached key(s) still in use, last successful fetch 3h0m ago")
	assertProblem(t, r, "Last sync finished with 1 error(s)")
	out := render(t, r)
	if !strings.Contains(out, "Last error-free sync:  ") || !strings.Contains(out, "3h0m ago") {
		t.Errorf("output does not show last error-free sync:\n%s", out)
	}
}

func TestBeforeFirstSync(t *testing.T) {
	f := newFixture(t, "alice octocat\n")
	r := Check(context.Background(), f.opts)
	if r.Healthy() || !r.StateMissing {
		t.Fatalf("Healthy = %v, StateMissing = %v", r.Healthy(), r.StateMissing)
	}
	assertProblem(t, r, "No sync has been recorded yet")
	if m := findMapping(t, r, "octocat"); m.Status != "not synced" || m.CachedKeys != 0 {
		t.Errorf("mapping = %+v", m)
	}
	out := render(t, r)
	if !strings.Contains(out, "Last sync:             never") || !strings.Contains(out, "unknown") {
		t.Errorf("output:\n%s", out)
	}
}

func TestMappingProblems(t *testing.T) {
	f := newFixture(t, "alice octocat\nalice ghost\nalice empty\nalice newbie\nbob octocat\nnobody octocat\n")
	f.cache(t, "alice", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFWa6tCCZNV5XTkJcYzdBavUlXLoT+VVkO7zGoigj9/9 github:octocat\n")
	f.opts.LookupUser = func(name string) error {
		if name == "nobody" {
			return user.UnknownUserError(name)
		}
		return nil
	}
	f.sshdT["nobody"] = f.sshdT["alice"]
	f.state(t, synced(time.Minute, map[string]*syncstate.User{
		"octocat": ok(time.Minute, 1),
		"ghost":   {Result: syncstate.ResultNotFound, LastAttempt: *at(time.Minute)},
		"empty":   {Result: syncstate.ResultNoKeys, LastAttempt: *at(time.Minute), LastSuccess: at(time.Minute)},
	}))

	r := Check(context.Background(), f.opts)
	assertProblem(t, r, "alice <- ghost: GitHub user not found")
	assertProblem(t, r, "alice <- empty: GitHub user has no public SSH keys")
	assertProblem(t, r, "alice <- newbie: not fetched yet")
	assertProblem(t, r, "bob <- octocat: 1 key(s) on GitHub but none cached")
	assertProblem(t, r, "Linux user nobody does not exist")
	if m := findMapping(t, r, "ghost"); m.Status != "not found" {
		t.Errorf("ghost status = %q", m.Status)
	}
	if got := len(r.Problems); got != 6 {
		t.Errorf("got %d problems, want 6: %q", got, r.Problems)
	}
}

func TestStaleSync(t *testing.T) {
	f := newFixture(t, "alice octocat\n")
	f.cache(t, "alice", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFWa6tCCZNV5XTkJcYzdBavUlXLoT+VVkO7zGoigj9/9 github:octocat\n")
	f.state(t, synced(2*time.Hour, map[string]*syncstate.User{"octocat": ok(2*time.Hour, 1)}))
	r := Check(context.Background(), f.opts)
	assertProblem(t, r, "Last sync ran 2h0m ago")
	assertProblem(t, r, "alice <- octocat: keys last fetched 2h0m ago")
	if m := findMapping(t, r, "octocat"); m.Status != "ok (stale)" {
		t.Errorf("status = %q", m.Status)
	}
}

func TestTimerAndSSHDProblems(t *testing.T) {
	f := newFixture(t, "alice octocat\n")
	f.cache(t, "alice", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFWa6tCCZNV5XTkJcYzdBavUlXLoT+VVkO7zGoigj9/9 github:octocat\n")
	f.state(t, synced(time.Minute, map[string]*syncstate.User{"octocat": ok(time.Minute, 1)}))
	f.timer = "LoadState=loaded\nUnitFileState=disabled\nActiveState=inactive\n"
	f.service = "Result=exit-code\n"
	f.sshdT["alice"] = "authorizedkeyscommand /other keys %u\nauthorizedkeyscommanduser nobody\n"
	write(t, f.opts.Paths.SSHDDropIn, "# edited\n")

	r := Check(context.Background(), f.opts)
	assertProblem(t, r, "gh-sks.timer is disabled, not enabled")
	assertProblem(t, r, "gh-sks.timer is inactive, not active")
	assertProblem(t, r, "Last gh-sks.service run did not succeed (exit-code)")
	assertProblem(t, r, "has been modified")
	assertProblem(t, r, `sshd for alice: effective AuthorizedKeysCommand is "/other keys %u"`)

	if err := os.Remove(f.opts.Paths.SSHDDropIn); err != nil {
		t.Fatal(err)
	}
	f.timer = "LoadState=not-found\n"
	r = Check(context.Background(), f.opts)
	assertProblem(t, r, "gh-sks.timer is not installed (not-found)")
	assertProblem(t, r, "drop-in")
}

func TestUncheckedWithoutRootOrSystemd(t *testing.T) {
	f := newFixture(t, "alice octocat\n")
	f.cache(t, "alice", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFWa6tCCZNV5XTkJcYzdBavUlXLoT+VVkO7zGoigj9/9 github:octocat\n")
	f.state(t, synced(time.Minute, map[string]*syncstate.User{"octocat": ok(time.Minute, 1)}))
	f.opts.IsRoot = false
	f.sysErr = errors.New("systemctl: not found")

	r := Check(context.Background(), f.opts)
	if !r.Healthy() {
		t.Errorf("checks that could not run were counted as problems: %q", r.Problems)
	}
	if len(r.Unchecked) != 2 {
		t.Fatalf("Unchecked = %q, want timer and sshd", r.Unchecked)
	}
	out := render(t, r)
	for _, want := range []string{"Not checked", "cannot query systemd: systemctl: not found", "requires root; run 'sudo gh-sks status'"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

func TestAgo(t *testing.T) {
	for d, want := range map[time.Duration]string{
		10 * time.Second:             "just now",
		14 * time.Minute:             "14m ago",
		25*time.Hour + 3*time.Minute: "25h3m ago",
		72 * time.Hour:               "3d ago",
		-time.Minute:                 "in the future; check the system clock",
	} {
		if got := ago(now, now.Add(-d)); got != want {
			t.Errorf("ago(%v) = %q, want %q", d, got, want)
		}
	}
}

func TestNextRun(t *testing.T) {
	up := func() (time.Duration, error) { return 51 * time.Hour, nil }
	for _, tc := range []struct {
		props map[string]string
		want  string
	}{
		{map[string]string{"NextElapseUSecRealtime": "Mon 2026-06-01 13:00:00 UTC"}, "Mon 2026-06-01 13:00:00 UTC"},
		{map[string]string{"NextElapseUSecRealtime": "", "NextElapseUSecMonotonic": "2d 3h 10min 0.5s"}, "(in 10m)"},
		{map[string]string{"NextElapseUSecMonotonic": "2d 2h"}, "due now"},
		{map[string]string{"NextElapseUSecMonotonic": "0"}, ""},
		{map[string]string{"NextElapseUSecMonotonic": "infinity"}, ""},
	} {
		got := nextRun(tc.props, fixedClock, up)
		if (tc.want == "" && got != "") || !strings.Contains(got, tc.want) {
			t.Errorf("nextRun(%v) = %q, want %q", tc.props, got, tc.want)
		}
	}
	noClock := func() (time.Duration, error) { return 0, errors.New("no clock") }
	if got := nextRun(map[string]string{"NextElapseUSecMonotonic": "1h"}, fixedClock, noClock); got != "" {
		t.Errorf("nextRun without clock = %q, want empty", got)
	}
}

func fixedClock() time.Time { return now }

// Slow account lookups between the report time and the timer check must
// not move a monotonic deadline earlier. The timer is due at uptime
// 51h10m, 10 minutes after the report time; 5 minutes of lookups later it
// is still due at that wall-clock time, now 5 minutes away.
func TestNextRunReadsClocksTogether(t *testing.T) {
	f := newFixture(t, "alice octocat\n")
	f.cache(t, "alice", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFWa6tCCZNV5XTkJcYzdBavUlXLoT+VVkO7zGoigj9/9 github:octocat\n")
	f.state(t, synced(time.Minute, map[string]*syncstate.User{"octocat": ok(time.Minute, 1)}))
	elapsed := time.Duration(0)
	f.opts.Now = func() time.Time { return now.Add(elapsed) }
	f.opts.Uptime = func() (time.Duration, error) { return 51*time.Hour + elapsed, nil }
	f.opts.LookupUser = func(string) error { elapsed += 5 * time.Minute; return nil }

	r := Check(context.Background(), f.opts)
	if elapsed == 0 {
		t.Fatal("LookupUser was not called")
	}
	want := now.Add(10*time.Minute).Local().Format("2006-01-02 15:04:05 MST") + " (in 5m)"
	if got := strings.Join(r.Timer, "; "); !strings.Contains(got, "Next run: "+want) {
		t.Errorf("timer = %q, want next run %q", got, want)
	}
}

func TestParseTimespan(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"15min 45.161274s": 15*time.Minute + 45161274*time.Microsecond,
		"1w 2d 3h":         9*24*time.Hour + 3*time.Hour,
		"500ms":            500 * time.Millisecond,
	} {
		if got, ok := parseTimespan(in); !ok || got != want {
			t.Errorf("parseTimespan(%q) = %v, %v; want %v", in, got, ok, want)
		}
	}
	for _, in := range []string{"", "n/a", "infinity", "5 parsecs", "s"} {
		if _, ok := parseTimespan(in); ok {
			t.Errorf("parseTimespan(%q) ok, want failure", in)
		}
	}
}

func TestMonotonicNow(t *testing.T) {
	a, err := monotonicNow()
	if err != nil {
		t.Skip(err)
	}
	time.Sleep(10 * time.Millisecond)
	if b, _ := monotonicNow(); a <= 0 || b <= a {
		t.Errorf("monotonicNow not increasing: %v then %v", a, b)
	}
}

// A hand-edited or truncated state file must produce a diagnostic, not a panic.
func TestOKStateWithoutLastSuccess(t *testing.T) {
	f := newFixture(t, "alice octocat\nalice empty\n")
	f.cache(t, "alice", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFWa6tCCZNV5XTkJcYzdBavUlXLoT+VVkO7zGoigj9/9 github:octocat\n")
	f.state(t, synced(time.Minute, map[string]*syncstate.User{
		"octocat": {Result: syncstate.ResultOK, LastAttempt: *at(time.Minute), Keys: 1},
		"empty":   {Result: syncstate.ResultNoKeys, LastAttempt: *at(time.Minute)},
	}))
	r := Check(context.Background(), f.opts)
	assertProblem(t, r, "alice <- octocat: sync state has no successful fetch time")
	assertProblem(t, r, "alice <- empty: sync state has no successful fetch time")
	if out := render(t, r); !strings.Contains(out, "ok (stale)") {
		t.Errorf("output:\n%s", out)
	}
}

func TestExecutableIssues(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "gh-sks")
	write(t, bin, "#!/bin/sh\n")
	if err := os.Chmod(bin, 0o644); err != nil {
		t.Fatal(err)
	}
	if got := executableIssues(bin); len(got) != 1 || !strings.Contains(got[0], "not executable (mode 0644)") {
		t.Errorf("0644 binary: %q", got)
	}
	if err := os.Chmod(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if got := executableIssues(bin); len(got) != 0 {
		t.Errorf("0755 binary: %q", got)
	}
	if got := executableIssues(dir); len(got) != 1 || !strings.Contains(got[0], "not a regular file") {
		t.Errorf("directory: %q", got)
	}
	if got := executableIssues(filepath.Join(dir, "missing")); len(got) != 0 {
		t.Errorf("missing binary should be left to CheckBinaryPermissions: %q", got)
	}
}

func TestExpiringGrants(t *testing.T) {
	// now is 2026-06-01T12:00:00Z.
	f := newFixture(t, "alice octocat expires=2026-07-01T00:00:00Z\n"+
		"alice octocat expires=2026-05-01T00:00:00Z\n"+ // older duplicate: latest expiry wins
		"alice defunkt expires=2026-05-01T00:00:00Z\n"+ // expired grant
		"bob temp expires=2026-06-01T11:00:00Z\n") // expired after the last sync cached it
	f.cache(t, "alice", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFWa6tCCZNV5XTkJcYzdBavUlXLoT+VVkO7zGoigj9/9 github:octocat expires=2026-07-01T00:00:00Z\n")
	f.cache(t, "bob", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOYytwlbC/MsJg+kxTnp/XuFLQ3kVOm+JvJNDW+R0GnT github:temp expires=2026-06-01T11:00:00Z\n")
	f.state(t, synced(5*time.Minute, map[string]*syncstate.User{"octocat": ok(5*time.Minute, 1)}))

	r := Check(context.Background(), f.opts)
	if !r.Healthy() {
		t.Fatalf("expired grants reported as problems: %q", r.Problems)
	}
	if m := findMapping(t, r, "octocat"); m.Status != "ok" || m.CachedKeys != 1 {
		t.Errorf("octocat = %+v, want ok with 1 cached key", m)
	}
	if m := findMapping(t, r, "defunkt"); m.Status != "expired" {
		t.Errorf("defunkt status = %q, want expired", m.Status)
	}
	if m := findMapping(t, r, "temp"); m.Status != "expired" || m.CachedKeys != 0 {
		t.Errorf("temp = %+v, want expired with no usable cached keys", m)
	}
	if len(r.Mappings) != 3 {
		t.Errorf("got %d mappings, want duplicates collapsed to 3", len(r.Mappings))
	}
}

// A shortened expiration that passes before the next sync leaves keys in the
// cache under their old expiration (or none). 'gh-sks keys' withholds them
// because the config no longer grants the pair, so they are not counted.
func TestExpiredGrantWithActiveCachedKeys(t *testing.T) {
	// now is 2026-06-01T12:00:00Z; the config now expires the grant at 11:00,
	// but the last sync cached keys with a later expiration and with none.
	f := newFixture(t, "alice octocat expires=2026-06-01T11:00:00Z\nbob octocat expires=2026-06-01T11:00:00Z\n")
	f.cache(t, "alice", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFWa6tCCZNV5XTkJcYzdBavUlXLoT+VVkO7zGoigj9/9 github:octocat expires=2026-07-01T00:00:00Z\n")
	f.cache(t, "bob", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFWa6tCCZNV5XTkJcYzdBavUlXLoT+VVkO7zGoigj9/9 github:octocat\n")
	f.state(t, synced(2*time.Minute, map[string]*syncstate.User{"octocat": ok(2*time.Minute, 1)}))

	r := Check(context.Background(), f.opts)
	if len(r.Problems) != 0 {
		t.Errorf("problems = %q, want none", r.Problems)
	}
	for _, m := range r.Mappings {
		if m.Status != "expired" || m.CachedKeys != 0 {
			t.Errorf("%s <- %s = %+v", m.LinuxUser, m.GitHubUser, m)
		}
	}
}

func TestPartiallyMissingCachedKeys(t *testing.T) {
	f := newFixture(t, "alice octocat\nbob octocat\n")
	f.cache(t, "alice", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFWa6tCCZNV5XTkJcYzdBavUlXLoT+VVkO7zGoigj9/9 github:octocat\n")
	f.cache(t, "bob", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFWa6tCCZNV5XTkJcYzdBavUlXLoT+VVkO7zGoigj9/9 github:octocat\nssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCEiwd5/0FfCvTqFN+d0dPCmsQdg2x4CIlsTroZxRrECkOcr15h7IjDB8fWGRlSKUEuqnP7Kl6iDSPMhqnY+GoPhIsHef9BXwr06hTfndHTwprEHYNseAiJbE66GcUaxApDnK9eYeyIwwfH1hkZUilBLqpz+ypeog0jzIap2PhqD4SLB3n/QV8K9OoU353R08KaxB2DbHgIiWxOuhnFGsQKQ5yvXmHsiMMHx9YZGVIpQS6qc/sqXqINI8yGqdj4ag+Eiwd5/0FfCvTqFN+d0dPCmsQdg2x4CIlsTroZxRrECkOcr15h7IjDB8fWGRlSKUEuqnP7Kl6iDSPMhqnY+GoP github:octocat\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGsjwNXzXRsR+baD8LCmFzVd6xEnfZGuCR05nGVbh5QN github:octocat\n")
	f.state(t, synced(time.Minute, map[string]*syncstate.User{"octocat": ok(time.Minute, 3)}))

	r := Check(context.Background(), f.opts)
	assertProblem(t, r, "alice <- octocat: only 1 of 3 key(s) from GitHub are cached")
	if len(r.Problems) != 1 {
		t.Errorf("problems = %q, want only alice's", r.Problems)
	}
	for _, m := range r.Mappings {
		want := map[string]string{"alice": "missing keys", "bob": "ok"}[m.LinuxUser]
		if m.Status != want {
			t.Errorf("%s status = %q, want %q", m.LinuxUser, m.Status, want)
		}
	}
}

// holdLock takes a lock exclusively the way sync or remove does.
func holdLock(t *testing.T, path string) (release func()) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	release = func() {
		once.Do(func() {
			_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
			f.Close()
		})
	}
	t.Cleanup(release)
	return release
}

// partialFixture has history recording 2 keys but only 1 cached, which is
// what status could see mid-way through a sync that shrinks the key set.
func partialFixture(t *testing.T) *fixture {
	f := newFixture(t, "alice octocat\n")
	f.opts.Paths.CacheLock = filepath.Join(t.TempDir(), "cache.lock")
	f.cache(t, "alice", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFWa6tCCZNV5XTkJcYzdBavUlXLoT+VVkO7zGoigj9/9 github:octocat\n")
	f.state(t, synced(time.Minute, map[string]*syncstate.User{"octocat": ok(time.Minute, 2)}))
	return f
}

func TestStatusWaitsForRunningSync(t *testing.T) {
	f := partialFixture(t)
	f.opts.LockWait = 5 * time.Second
	release := holdLock(t, f.opts.Paths.CacheLock)
	time.AfterFunc(200*time.Millisecond, release)

	start := time.Now()
	r := Check(context.Background(), f.opts)
	if waited := time.Since(start); waited < 150*time.Millisecond {
		t.Errorf("status returned after %v without waiting for the sync lock", waited)
	}
	if len(r.Unchecked) != 0 {
		t.Errorf("Unchecked = %q, want none once the sync finished", r.Unchecked)
	}
	assertProblem(t, r, "only 1 of 2 key(s)")
}

func TestStatusSkipsKeyComparisonDuringLongSync(t *testing.T) {
	f := partialFixture(t)
	f.opts.LockWait = 50 * time.Millisecond
	holdLock(t, f.opts.Paths.CacheLock)

	r := Check(context.Background(), f.opts)
	if !r.Healthy() {
		t.Errorf("mid-sync snapshot reported as problems: %q", r.Problems)
	}
	if len(r.Unchecked) != 1 || !strings.Contains(r.Unchecked[0], "A sync or removal was still running") {
		t.Errorf("Unchecked = %q, want a sync-in-progress note", r.Unchecked)
	}
	if m := findMapping(t, r, "octocat"); m.Status != "ok" || m.CachedKeys != 1 {
		t.Errorf("mapping = %+v", m)
	}
}

func TestStatusWithoutLockFile(t *testing.T) {
	f := partialFixture(t) // lock file path set but never created
	r := Check(context.Background(), f.opts)
	if len(r.Unchecked) != 0 {
		t.Errorf("Unchecked = %q", r.Unchecked)
	}
	if _, err := os.Stat(f.opts.Paths.CacheLock); err == nil {
		t.Error("status created the sync lock file")
	}
	assertProblem(t, r, "only 1 of 2 key(s)")
}

// 'gh-sks remove' holds only the cache lock while it edits the config and
// deletes cached keys; status must wait for it too.
func TestStatusWaitsForRemove(t *testing.T) {
	f := partialFixture(t)
	f.opts.LockWait = 5 * time.Second
	release := holdLock(t, f.opts.Paths.CacheLock)
	time.AfterFunc(200*time.Millisecond, func() {
		// The removal drops the mapping and its cached keys, then unlocks.
		write(t, f.opts.Paths.ConfigFile, "")
		_ = os.Remove(filepath.Join(f.opts.Paths.CacheDir, "alice"))
		release()
	})

	r := Check(context.Background(), f.opts)
	if len(r.Mappings) != 0 || len(r.Unchecked) != 0 {
		t.Errorf("mappings = %+v, unchecked = %q; want the post-removal view", r.Mappings, r.Unchecked)
	}
	for _, p := range r.Problems {
		if strings.Contains(p, "cached") {
			t.Errorf("reported a removal in progress as a cache problem: %q", p)
		}
	}
}

// Sync takes the sync lock non-blocking to detect another sync, so status
// must never hold it, or a scheduled sync would fail with ErrLocked.
func TestStatusDoesNotTouchSyncLock(t *testing.T) {
	f := partialFixture(t)
	f.opts.Paths.LockFile = filepath.Join(t.TempDir(), "sync.lock")
	f.opts.LockWait = 5 * time.Second
	holdLock(t, f.opts.Paths.LockFile)

	start := time.Now()
	r := Check(context.Background(), f.opts)
	if waited := time.Since(start); waited > time.Second {
		t.Errorf("status waited %v on the sync lock", waited)
	}
	if len(r.Unchecked) != 0 {
		t.Errorf("Unchecked = %q", r.Unchecked)
	}
}

func TestUnconfiguredCachedGrants(t *testing.T) {
	f := newFixture(t, "alice octocat\n")
	f.cache(t, "alice", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFWa6tCCZNV5XTkJcYzdBavUlXLoT+VVkO7zGoigj9/9 github:octocat\nssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCEiwd5/0FfCvTqFN+d0dPCmsQdg2x4CIlsTroZxRrECkOcr15h7IjDB8fWGRlSKUEuqnP7Kl6iDSPMhqnY+GoPhIsHef9BXwr06hTfndHTwprEHYNseAiJbE66GcUaxApDnK9eYeyIwwfH1hkZUilBLqpz+ypeog0jzIap2PhqD4SLB3n/QV8K9OoU353R08KaxB2DbHgIiWxOuhnFGsQKQ5yvXmHsiMMHx9YZGVIpQS6qc/sqXqINI8yGqdj4ag+Eiwd5/0FfCvTqFN+d0dPCmsQdg2x4CIlsTroZxRrECkOcr15h7IjDB8fWGRlSKUEuqnP7Kl6iDSPMhqnY+GoP github:defunkt\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHyBB71cGFci6b1IvIPJJoMhRCJVbtuWBPoBw9UvVFZM someone@laptop\n")
	f.cache(t, "carol", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGsjwNXzXRsR+baD8LCmFzVd6xEnfZGuCR05nGVbh5QN github:ghost\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAID851cNI5bedBuhCwRTmzFcVg7v0TksOv9oaAewFdF1D github:ghost expires=2026-05-01T00:00:00Z\n")
	f.state(t, synced(time.Minute, map[string]*syncstate.User{"octocat": ok(time.Minute, 1)}))

	r := Check(context.Background(), f.opts)
	// 'gh-sks keys' withholds tagged keys whose mapping is gone, so only
	// the key gh-sks did not add still authorizes logins.
	assertProblem(t, r, "alice: 1 cached key(s) not added by gh-sks still authorize logins")
	if len(r.Problems) != 1 {
		t.Errorf("problems = %q, want 1", r.Problems)
	}
	if m := findMapping(t, r, "octocat"); m.Status != "ok" || m.CachedKeys != 1 {
		t.Errorf("configured mapping = %+v", m)
	}
}

func TestStatusDoesNotBlockOnFIFOState(t *testing.T) {
	f := newFixture(t, "alice octocat\n")
	if err := syscall.Mkfifo(f.opts.Paths.StateFile, 0o644); err != nil {
		t.Fatal(err)
	}
	done := make(chan *Report, 1)
	go func() { done <- Check(context.Background(), f.opts) }()
	select {
	case r := <-done:
		assertProblem(t, r, "Cannot read sync state")
	case <-time.After(5 * time.Second):
		t.Fatal("status blocked on a FIFO state file")
	}
}

// A FIFO planted at the cache lock path must not hang status. Status cannot
// coordinate with writers through it, so it reports the problem and skips
// the cache comparisons.
func TestStatusRejectsFIFOCacheLock(t *testing.T) {
	f := partialFixture(t)
	if err := syscall.Mkfifo(f.opts.Paths.CacheLock, 0o644); err != nil {
		t.Fatal(err)
	}
	done := make(chan *Report, 1)
	go func() { done <- Check(context.Background(), f.opts) }()
	select {
	case r := <-done:
		assertProblem(t, r, "Cannot take the cache lock")
		for _, p := range r.Problems {
			if strings.Contains(p, "of 2 key(s)") {
				t.Errorf("compared cache counts without the lock: %q", p)
			}
		}
	case <-time.After(5 * time.Second):
		t.Fatal("status blocked on a FIFO cache lock")
	}
}

func TestSurplusCachedKeys(t *testing.T) {
	f := newFixture(t, "alice octocat\nbob ghost\ncarol empty\n")
	f.cache(t, "alice", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFWa6tCCZNV5XTkJcYzdBavUlXLoT+VVkO7zGoigj9/9 github:octocat\nssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQAllOMNzSypEfxiH8dz6cdRt5OPtZW51PcdL95f33n6tR42bqRBGF3GM0V3bmaenmel1g+e+LkAQKhEExuISRplJZTjDc0sqRH8Yh/Hc+nHUbeTj7WVudT3HS/eX995+rUeNm6kQRhdxjNFd25mnp5npdYPnvi5AECoRBMbiEkaZSWU4w3NLKkR/GIfx3Ppx1G3k4+1lbnU9x0v3l/fefq1HjZupEEYXcYzRXduZp6eZ6XWD574uQBAqEQTG4hJGmUllOMNzSypEfxiH8dz6cdRt5OPtZW51PcdL95f33n6tR42bqRBGF3GM0V3bmaenmel1g+e+LkAQKhEExuISRpl github:octocat\n")
	f.cache(t, "bob", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDM+Ch4ngV0M7uVcRz/j3JPVbGPjvuKztK7o7tbXAZGj github:ghost\n")
	f.cache(t, "carol", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKn1FWa9ZwX36mrVS7netEn3lVgtZSmg4iIHuJgSM+xY github:empty\n")
	f.state(t, synced(time.Minute, map[string]*syncstate.User{
		"octocat": ok(time.Minute, 1),
		"ghost":   {Result: syncstate.ResultNotFound, LastAttempt: *at(time.Minute)},
		"empty":   {Result: syncstate.ResultNoKeys, LastAttempt: *at(time.Minute), LastSuccess: at(time.Minute)},
	}))

	r := Check(context.Background(), f.opts)
	assertProblem(t, r, "alice <- octocat: 2 key(s) cached but GitHub listed only 1; the extra key(s) still authorize logins")
	assertProblem(t, r, "bob <- ghost: 1 cached key(s) still authorize logins; run 'sudo gh-sks sync' to remove them")
	assertProblem(t, r, "carol <- empty: 1 cached key(s) still authorize logins")
	if m := findMapping(t, r, "octocat"); m.Status != "extra keys" {
		t.Errorf("octocat status = %q, want extra keys", m.Status)
	}
}

// openTree makes every directory from dir up to (not including) /tmp
// traversable by others, since t.TempDir creates them 0700.
func openTree(t *testing.T, dir string) {
	t.Helper()
	for d := dir; d != os.TempDir() && d != filepath.Dir(d); d = filepath.Dir(d) {
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

// nobody is an account that owns none of the test's files and is in none of
// their groups.
var nobody = &Account{Name: "gh-sks", UID: 65534, GIDs: []int{65534}}

func TestBinaryAccessForServiceAccount(t *testing.T) {
	dir := t.TempDir()
	openTree(t, dir)
	bin := filepath.Join(dir, "gh-sks")
	write(t, bin, "#!/bin/sh\n")
	me := &Account{Name: "gh-sks", UID: os.Getuid(), GIDs: []int{os.Getgid()}}
	inGroup := &Account{Name: "gh-sks", UID: 65534, GIDs: []int{os.Getgid()}}

	chmod := func(p string, m os.FileMode) {
		t.Helper()
		if err := os.Chmod(p, m); err != nil {
			t.Fatal(err)
		}
	}
	chmod(bin, 0o700)
	if got := binaryAccessIssues(bin, nobody); len(got) != 1 || !strings.Contains(got[0], "gh-sks cannot execute") {
		t.Errorf("0700 binary: %q", got)
	}
	if got := binaryAccessIssues(bin, me); len(got) != 0 {
		t.Errorf("owner of 0700 binary: %q", got)
	}
	chmod(bin, 0o750)
	if got := binaryAccessIssues(bin, inGroup); len(got) != 0 {
		t.Errorf("group member, 0750 binary: %q", got)
	}
	if got := binaryAccessIssues(bin, nobody); len(got) != 1 {
		t.Errorf("non-member, 0750 binary: %q", got)
	}
	chmod(bin, 0o755)
	if got := binaryAccessIssues(bin, nobody); len(got) != 0 {
		t.Errorf("0755 binary: %q", got)
	}
	chmod(dir, 0o700)
	if got := binaryAccessIssues(bin, nobody); len(got) != 1 || !strings.Contains(got[0], "cannot traverse "+dir) {
		t.Errorf("0700 parent directory: %q", got)
	}
}

// A symlinked path is resolved the way the kernel does: the parents of the
// original path must be traversable too, not just those of the target.
func TestBinaryAccessThroughSymlinks(t *testing.T) {
	root := t.TempDir()
	openTree(t, root)
	real := filepath.Join(root, "opt", "bin")
	if err := os.MkdirAll(real, 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(real, "gh-sks"), "#!/bin/sh\n")
	if err := os.Chmod(filepath.Join(real, "gh-sks"), 0o755); err != nil {
		t.Fatal(err)
	}
	usrLocal := filepath.Join(root, "usr", "local")
	if err := os.MkdirAll(usrLocal, 0o755); err != nil {
		t.Fatal(err)
	}
	// usr/local/bin -> ../../opt/bin (relative), so the link path is
	// usr/local/bin/gh-sks and its target lives under opt/bin.
	if err := os.Symlink("../../opt/bin", filepath.Join(usrLocal, "bin")); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(usrLocal, "bin", "gh-sks")
	if got := binaryAccessIssues(link, nobody); len(got) != 0 {
		t.Fatalf("all traversable: %q", got)
	}

	// The target's directories are fine, but the link's parent is not.
	if err := os.Chmod(usrLocal, 0o700); err != nil {
		t.Fatal(err)
	}
	if got := binaryAccessIssues(link, nobody); len(got) != 1 || !strings.Contains(got[0], "cannot traverse "+usrLocal) {
		t.Errorf("0700 directory on the link path: %q", got)
	}
	if err := os.Chmod(usrLocal, 0o755); err != nil {
		t.Fatal(err)
	}

	// And a directory only on the target side is checked as well.
	if err := os.Chmod(filepath.Join(root, "opt"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got := binaryAccessIssues(link, nobody); len(got) != 1 || !strings.Contains(got[0], "cannot traverse "+filepath.Join(root, "opt")) {
		t.Errorf("0700 directory on the target path: %q", got)
	}
}

func TestCacheAccessForServiceAccount(t *testing.T) {
	f := newFixture(t, "alice octocat\nbob octocat\n")
	openTree(t, f.opts.Paths.CacheDir)
	f.cache(t, "alice", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFWa6tCCZNV5XTkJcYzdBavUlXLoT+VVkO7zGoigj9/9 github:octocat\n")
	f.cache(t, "bob", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFWa6tCCZNV5XTkJcYzdBavUlXLoT+VVkO7zGoigj9/9 github:octocat\n")
	if err := os.Chmod(filepath.Join(f.opts.Paths.CacheDir, "bob"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.state(t, synced(time.Minute, map[string]*syncstate.User{"octocat": ok(time.Minute, 1)}))
	f.opts.ServiceAccount = func() (*Account, error) { return nobody, nil }

	r := Check(context.Background(), f.opts)
	assertProblem(t, r, "gh-sks cannot read cached keys for bob (mode 0600)")
	if len(r.Problems) != 1 {
		t.Errorf("problems = %q, want only bob's unreadable entry", r.Problems)
	}

	if err := os.Chmod(f.opts.Paths.CacheDir, 0o700); err != nil {
		t.Fatal(err)
	}
	r = Check(context.Background(), f.opts)
	assertProblem(t, r, "gh-sks cannot traverse "+f.opts.Paths.CacheDir+", so 'gh-sks keys' cannot read any cached keys")
}

// keycache opens the cache directory O_RDONLY, so search permission alone
// (for example root-owned mode 0711) is not enough for 'gh-sks keys'.
func TestCacheDirectoryNeedsRead(t *testing.T) {
	f := newFixture(t, "alice octocat\n")
	openTree(t, f.opts.Paths.CacheDir)
	f.cache(t, "alice", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFWa6tCCZNV5XTkJcYzdBavUlXLoT+VVkO7zGoigj9/9 github:octocat\n")
	f.state(t, synced(time.Minute, map[string]*syncstate.User{"octocat": ok(time.Minute, 1)}))
	f.opts.ServiceAccount = func() (*Account, error) { return nobody, nil }
	if err := os.Chmod(f.opts.Paths.CacheDir, 0o711); err != nil {
		t.Fatal(err)
	}
	r := Check(context.Background(), f.opts)
	assertProblem(t, r, "gh-sks cannot read the cache directory "+f.opts.Paths.CacheDir+" (mode 0711)")
}

// A sync that finishes while status waits for the cache lock must not have
// its timestamps shown as being in the future.
func TestReportTimeTakenAfterLockWait(t *testing.T) {
	f := partialFixture(t)
	f.cache(t, "alice", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFWa6tCCZNV5XTkJcYzdBavUlXLoT+VVkO7zGoigj9/9 github:octocat\nssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCEiwd5/0FfCvTqFN+d0dPCmsQdg2x4CIlsTroZxRrECkOcr15h7IjDB8fWGRlSKUEuqnP7Kl6iDSPMhqnY+GoPhIsHef9BXwr06hTfndHTwprEHYNseAiJbE66GcUaxApDnK9eYeyIwwfH1hkZUilBLqpz+ypeog0jzIap2PhqD4SLB3n/QV8K9OoU353R08KaxB2DbHgIiWxOuhnFGsQKQ5yvXmHsiMMHx9YZGVIpQS6qc/sqXqINI8yGqdj4ag+Eiwd5/0FfCvTqFN+d0dPCmsQdg2x4CIlsTroZxRrECkOcr15h7IjDB8fWGRlSKUEuqnP7Kl6iDSPMhqnY+GoP github:octocat\n")
	var mu sync.Mutex
	clock := now
	f.opts.Now = func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }
	f.opts.LockWait = 5 * time.Second
	release := holdLock(t, f.opts.Paths.CacheLock)
	time.AfterFunc(200*time.Millisecond, func() {
		// The sync finishes 10 minutes later, while status is waiting.
		mu.Lock()
		clock = now.Add(10 * time.Minute)
		mu.Unlock()
		finished := now.Add(9 * time.Minute)
		f.state(t, &syncstate.State{
			LastRun:           &syncstate.Run{Started: now, Finished: finished},
			LastSuccessfulRun: &finished,
			Users: map[string]*syncstate.User{"octocat": {
				Result: syncstate.ResultOK, LastAttempt: finished, LastSuccess: &finished, Keys: 2,
			}},
		})
		release()
	})

	r := Check(context.Background(), f.opts)
	out := render(t, r)
	if strings.Contains(out, "in the future") {
		t.Errorf("fresh sync shown as in the future:\n%s", out)
	}
	if !r.Healthy() || !strings.Contains(out, "1m ago") {
		t.Errorf("problems = %q, output:\n%s", r.Problems, out)
	}
}

// An expired grant still shows the last successful fetch recorded for its
// GitHub user, for example one fetched before the grant expired.
func TestExpiredGrantKeepsFetchHistory(t *testing.T) {
	// now is 2026-06-01T12:00:00Z; the grant expired at 11:00, after the
	// last sync at 11:00 - 2h.
	f := newFixture(t, "bob temp expires=2026-06-01T11:00:00Z\n")
	f.state(t, synced(2*time.Hour, map[string]*syncstate.User{"temp": ok(2*time.Hour, 1)}))

	r := Check(context.Background(), f.opts)
	m := findMapping(t, r, "temp")
	if m.Status != "expired" || m.LastSuccess == nil || !m.LastSuccess.Equal(now.Add(-2*time.Hour)) {
		t.Errorf("temp = %+v, want expired with last success 2h ago", m)
	}
	if out := render(t, r); !strings.Contains(out, "2h0m ago") {
		t.Errorf("last successful fetch not shown:\n%s", out)
	}
}

// An account service that cannot be reached (LDAP down, getent failing)
// must not make status claim the user is missing.
func TestUnverifiedLinuxUser(t *testing.T) {
	f := newFixture(t, "alice octocat\n")
	f.cache(t, "alice", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFWa6tCCZNV5XTkJcYzdBavUlXLoT+VVkO7zGoigj9/9 github:octocat\n")
	f.state(t, synced(time.Minute, map[string]*syncstate.User{"octocat": ok(time.Minute, 1)}))
	f.opts.LookupUser = func(string) error { return errors.New("getent passwd: exit status 1") }

	r := Check(context.Background(), f.opts)
	if !r.Healthy() {
		t.Errorf("unverified user reported as a problem: %q", r.Problems)
	}
	if !slices.ContainsFunc(r.Unchecked, func(s string) bool {
		return strings.Contains(s, "Could not look up Linux user alice: getent passwd: exit status 1")
	}) {
		t.Errorf("unchecked = %q, want the failed lookup", r.Unchecked)
	}
}

// chmod o+x does nothing for an account that owns the directory or is in
// its group, and 'gh-sks install' only resets the directories it manages.
func TestAccessHints(t *testing.T) {
	dir := t.TempDir()
	uid, gid := os.Getuid(), os.Getgid()
	owner := &Account{Name: "gh-sks", UID: uid, GIDs: []int{65534}}
	member := &Account{Name: "gh-sks", UID: 65534, GIDs: []int{gid}}
	for _, c := range []struct {
		acct *Account
		perm os.FileMode
		want string
	}{
		{owner, permSearch, "sudo chmod u+x " + dir},
		{member, permSearch, "sudo chmod g+x " + dir},
		{nobody, permSearch, "sudo chmod o+x " + dir},
		{member, permRead, "sudo chmod g+r " + dir},
	} {
		if got := c.acct.grantHint(dir, c.perm); got != c.want {
			t.Errorf("grantHint(uid %d, gids %v, %o) = %q, want %q", c.acct.UID, c.acct.GIDs, c.perm, got, c.want)
		}
	}

	p := setup.Paths{StateDir: filepath.Join(dir, "state"), CacheDir: filepath.Join(dir, "state", "keys")}
	if err := os.MkdirAll(p.CacheDir, 0o755); err != nil {
		t.Fatal(err)
	}
	real := func(s string) string { r, _ := filepath.EvalSymlinks(s); return r }
	if got := nobody.dirHint(p, real(p.CacheDir), permRead); got != "sudo gh-sks install" {
		t.Errorf("dirHint(cache dir) = %q, want install", got)
	}
	if got := nobody.dirHint(p, real(dir), permSearch); got != "sudo chmod o+x "+real(dir) {
		t.Errorf("dirHint(parent) = %q, want a chmod on the parent", got)
	}
}

// Account lookups can stall on a directory service, so none may run while
// status holds the cache lock that sync and 'gh-sks remove' wait for.
func TestAccountLookupsRunOutsideCacheLock(t *testing.T) {
	f := newFixture(t, "alice octocat\nbob octocat\n")
	f.opts.Paths.CacheLock = filepath.Join(t.TempDir(), "cache.lock")
	if err := os.WriteFile(f.opts.Paths.CacheLock, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	f.cache(t, "alice", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFWa6tCCZNV5XTkJcYzdBavUlXLoT+VVkO7zGoigj9/9 github:octocat\n")
	f.cache(t, "bob", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFWa6tCCZNV5XTkJcYzdBavUlXLoT+VVkO7zGoigj9/9 github:octocat\n")
	f.state(t, synced(time.Minute, map[string]*syncstate.User{"octocat": ok(time.Minute, 1)}))
	lockFree := func(who string) {
		fd, err := syscall.Open(f.opts.Paths.CacheLock, syscall.O_RDONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer syscall.Close(fd)
		if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			t.Errorf("%s looked up while the cache lock was held: %v", who, err)
		}
	}
	acct := f.opts.ServiceAccount
	f.opts.ServiceAccount = func() (*Account, error) { lockFree("service account"); return acct() }
	lookups := 0
	f.opts.LookupUser = func(name string) error { lookups++; lockFree(name); return nil }

	r := Check(context.Background(), f.opts)
	if lookups != 2 {
		t.Errorf("LookupUser called %d times, want once per Linux user", lookups)
	}
	if !r.Healthy() {
		t.Errorf("problems: %q", r.Problems)
	}
}

// Only a missing service account is a problem; a lookup that fails (or
// could not list its groups) leaves the access checks unchecked.
func TestServiceAccountLookupFailures(t *testing.T) {
	setupFixture := func(t *testing.T) *fixture {
		f := newFixture(t, "alice octocat\n")
		f.cache(t, "alice", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFWa6tCCZNV5XTkJcYzdBavUlXLoT+VVkO7zGoigj9/9 github:octocat\n")
		f.state(t, synced(time.Minute, map[string]*syncstate.User{"octocat": ok(time.Minute, 1)}))
		f.opts.CheckBinary = nil // the default, which uses the account
		f.opts.Paths.Binary = os.Args[0]
		return f
	}

	f := setupFixture(t)
	f.opts.ServiceAccount = func() (*Account, error) { return nil, user.UnknownUserError("gh-sks") }
	r := Check(context.Background(), f.opts)
	assertProblem(t, r, "Service account gh-sks not found")

	f = setupFixture(t)
	f.opts.ServiceAccount = func() (*Account, error) {
		return nil, errors.New("group memberships: id -G: signal: killed")
	}
	r = Check(context.Background(), f.opts)
	for _, p := range r.Problems {
		if strings.Contains(p, "gh-sks") && strings.Contains(p, "not found") {
			t.Errorf("failed lookup reported as a missing account: %q", p)
		}
	}
	if !slices.ContainsFunc(r.Unchecked, func(s string) bool {
		return strings.Contains(s, "could not look up the account: group memberships: id -G: signal: killed")
	}) {
		t.Errorf("unchecked = %q, want the failed lookup", r.Unchecked)
	}
}

// sshd ignores comment lines in what 'gh-sks keys' prints: a commented-out
// key must not count as cached, and a comment is not a stray key.
func TestCacheComments(t *testing.T) {
	f := newFixture(t, "alice octocat\n")
	f.cache(t, "alice", "# keys for alice\n  # ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFWa6tCCZNV5XTkJcYzdBavUlXLoT+VVkO7zGoigj9/9 github:octocat\n#ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCEiwd5/0FfCvTqFN+d0dPCmsQdg2x4CIlsTroZxRrECkOcr15h7IjDB8fWGRlSKUEuqnP7Kl6iDSPMhqnY+GoPhIsHef9BXwr06hTfndHTwprEHYNseAiJbE66GcUaxApDnK9eYeyIwwfH1hkZUilBLqpz+ypeog0jzIap2PhqD4SLB3n/QV8K9OoU353R08KaxB2DbHgIiWxOuhnFGsQKQ5yvXmHsiMMHx9YZGVIpQS6qc/sqXqINI8yGqdj4ag+Eiwd5/0FfCvTqFN+d0dPCmsQdg2x4CIlsTroZxRrECkOcr15h7IjDB8fWGRlSKUEuqnP7Kl6iDSPMhqnY+GoP github:octocat\n")
	f.state(t, synced(time.Minute, map[string]*syncstate.User{"octocat": ok(time.Minute, 1)}))

	r := Check(context.Background(), f.opts)
	assertProblem(t, r, "alice <- octocat: 1 key(s) on GitHub but none cached")
	for _, p := range r.Problems {
		if strings.Contains(p, "not added by gh-sks") {
			t.Errorf("comment reported as a stray key: %q", p)
		}
	}
	if m := findMapping(t, r, "octocat"); m.CachedKeys != 0 {
		t.Errorf("CachedKeys = %d, want commented-out keys ignored", m.CachedKeys)
	}
}

func TestPubkeyAuthIssues(t *testing.T) {
	for _, c := range []struct {
		sshdT string
		want  int
	}{
		{"pubkeyauthentication yes\nauthenticationmethods any\n", 0},
		{"pubkeyauthentication no\n", 1},
		{"authenticationmethods publickey,password publickey,keyboard-interactive\n", 0},
		{"authenticationmethods password keyboard-interactive:pam\n", 1},
		{"authenticationmethods password publickey:x\n", 0},
		{"pubkeyauthentication no\nauthenticationmethods password\n", 2},
	} {
		if got := pubkeyAuthIssues([]byte(c.sshdT)); len(got) != c.want {
			t.Errorf("pubkeyAuthIssues(%q) = %q, want %d issue(s)", c.sshdT, got, c.want)
		}
	}
}

// sshd that never tries public keys makes every gh-sks key useless, even
// when AuthorizedKeysCommand is set correctly.
func TestPubkeyAuthenticationDisabled(t *testing.T) {
	f := newFixture(t, "alice octocat\n")
	f.cache(t, "alice", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFWa6tCCZNV5XTkJcYzdBavUlXLoT+VVkO7zGoigj9/9 github:octocat\n")
	f.state(t, synced(time.Minute, map[string]*syncstate.User{"octocat": ok(time.Minute, 1)}))
	f.sshdT["alice"] += "pubkeyauthentication no\n"

	r := Check(context.Background(), f.opts)
	assertProblem(t, r, "sshd for alice: PubkeyAuthentication is no, so the keys gh-sks serves are never used")
}

// A cache entry status cannot read was not checked for keys that still
// authorize logins; for a Linux user no mapping covers, nothing else
// reports it.
func TestUnreadableUnmappedCacheEntry(t *testing.T) {
	f := newFixture(t, "alice octocat\n")
	f.cache(t, "alice", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFWa6tCCZNV5XTkJcYzdBavUlXLoT+VVkO7zGoigj9/9 github:octocat\n")
	f.state(t, synced(time.Minute, map[string]*syncstate.User{"octocat": ok(time.Minute, 1)}))
	// A sparse file over keycache.MaxEntrySize cannot be read, even as root.
	if err := os.WriteFile(filepath.Join(f.opts.Paths.CacheDir, "dave"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(filepath.Join(f.opts.Paths.CacheDir, "dave"), keycache.MaxEntrySize+1); err != nil {
		t.Fatal(err)
	}

	r := Check(context.Background(), f.opts)
	assertProblem(t, r, "Cannot read cached keys for dave, which no mapping covers")
}

// The kernel follows a symlink before applying a later "..", and looking up
// ".." needs search permission on the directory it leaves. Cleaning the
// path lexically would check a different file, or none at all.
func TestBinaryAccessDotDotAfterSymlink(t *testing.T) {
	root := t.TempDir()
	openTree(t, root)
	deep := filepath.Join(root, "x", "y")
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "a"), 0o755); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(root, "x", "gh-sks")
	write(t, bin, "#!/bin/sh\n")
	if err := os.Chmod(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(deep, filepath.Join(root, "a", "link")); err != nil {
		t.Fatal(err)
	}
	// a/link/../gh-sks is x/y/../gh-sks = x/gh-sks; lexically it would be
	// a/gh-sks, which does not exist.
	path := root + "/a/link/../gh-sks"
	acctReal := func(p string) string { r, _ := filepath.EvalSymlinks(p); return r }
	if final, blocked, ok := nobody.reach(path); !ok || blocked != "" || final != acctReal(bin) {
		t.Fatalf("reach(%s) = %q, %q, %v; want %s", path, final, blocked, ok, bin)
	}

	if err := os.Chmod(deep, 0o700); err != nil {
		t.Fatal(err)
	}
	if got := binaryAccessIssues(path, nobody); len(got) != 1 || !strings.Contains(got[0], "cannot traverse "+acctReal(deep)) {
		t.Errorf("0700 directory left through '..': %q", got)
	}
}

// sshd rejects a key whose data is mangled, even when gh-sks's tag is
// intact, so status must not count it as cached.
func TestMalformedCachedKey(t *testing.T) {
	f := newFixture(t, "alice octocat\n")
	f.cache(t, "alice", "ssh-ed25519 not-base64!! github:octocat\nssh-rsa AAAAC3NzaC1lZDI1NTE5 github:octocat\nssh-ed25519 junk github:defunkt\n")
	f.state(t, synced(time.Minute, map[string]*syncstate.User{"octocat": ok(time.Minute, 2)}))

	r := Check(context.Background(), f.opts)
	assertProblem(t, r, "alice <- octocat: 2 key(s) on GitHub but none cached")
	for _, p := range r.Problems {
		if strings.Contains(p, "defunkt") {
			t.Errorf("malformed key reported as still authorizing logins: %q", p)
		}
	}
}

// Keys that have not synced within max_stale stay cached, but 'gh-sks keys'
// refuses them: status counts them as unusable and reports the cutoff, and
// warns once half the limit has passed.
func TestMaxStale(t *testing.T) {
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFWa6tCCZNV5XTkJcYzdBavUlXLoT+VVkO7zGoigj9/9"
	f := newFixture(t, "alice octocat max_stale=1h\nbob octocat max_stale=4h\n")
	syncedAt := now.Add(-3 * time.Hour).Format(time.RFC3339)
	f.cache(t, "alice", key+" synced="+syncedAt+" github:octocat\n")
	f.cache(t, "bob", key+" synced="+syncedAt+" github:octocat\n")
	f.state(t, synced(5*time.Minute, map[string]*syncstate.User{
		"octocat": {Result: syncstate.ResultError, LastAttempt: *at(5 * time.Minute), LastSuccess: at(3 * time.Hour), Error: "dial tcp: i/o timeout"},
	}, "github octocat: dial tcp: i/o timeout"))

	r := Check(context.Background(), f.opts)
	assertProblem(t, r, "alice <- octocat: cached keys last synced 3h0m ago are past max_stale 1h and no longer authorize logins")
	assertProblem(t, r, "bob <- octocat: cached keys last synced 3h0m ago stop authorizing logins at")
	for _, m := range r.Mappings {
		switch m.LinuxUser {
		case "alice":
			if m.CachedKeys != 0 || !strings.Contains(m.Status, "past max_stale") || m.MaxStale.String() != "1h" {
				t.Errorf("alice = %+v, want no usable keys, past max_stale", m)
			}
		case "bob":
			if m.CachedKeys != 1 || strings.Contains(m.Status, "past max_stale") || m.MaxStale.String() != "4h" {
				t.Errorf("bob = %+v, want 1 usable key", m)
			}
		}
	}
	var out bytes.Buffer
	if err := r.Write(&out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "MAX STALE") {
		t.Errorf("output lacks a MAX STALE column:\n%s", out.String())
	}
}

// A successful fetch whose keys have since passed max_stale leaves them
// cached but withheld: they are reported as past max_stale, not missing.
// The cache's sync times alone decide, so the report does not depend on
// the fetch history.
func TestMaxStaleWithoutMissingOrHistory(t *testing.T) {
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFWa6tCCZNV5XTkJcYzdBavUlXLoT+VVkO7zGoigj9/9"
	f := newFixture(t, "alice octocat max_stale=1h\nbob ghost max_stale=1h\n")
	syncedAt := now.Add(-3 * time.Hour).Format(time.RFC3339)
	f.cache(t, "alice", key+" synced="+syncedAt+" github:octocat\n")
	f.cache(t, "bob", key+" synced="+syncedAt+" github:ghost\n")
	// octocat's last fetch succeeded (3h ago); ghost has no fetch history.
	f.state(t, synced(3*time.Hour, map[string]*syncstate.User{"octocat": ok(3*time.Hour, 1)}))

	r := Check(context.Background(), f.opts)
	assertProblem(t, r, "alice <- octocat: cached keys last synced 3h0m ago are past max_stale 1h")
	assertProblem(t, r, "bob <- ghost: cached keys last synced 3h0m ago are past max_stale 1h")
	for _, p := range r.Problems {
		if strings.Contains(p, "none cached") || strings.Contains(p, "are cached") {
			t.Errorf("withheld keys reported as missing: %q", p)
		}
	}
}

// 'gh-sks keys' reads the mapping file and settings as the service account,
// so status reports files that account cannot read.
func TestPolicyFilesUnreadableByServiceAccount(t *testing.T) {
	f := newFixture(t, "alice octocat\n")
	settings := filepath.Join(filepath.Dir(f.opts.Paths.ConfigFile), "gh-sks.conf")
	write(t, settings, "max_stale = 1h\n")
	f.opts.Paths.SettingsFile = settings
	for _, p := range []string{f.opts.Paths.ConfigFile, settings} {
		if err := os.Chmod(p, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// t.TempDir creates 0700 directories; let any account traverse them,
	// so only the files' own modes are in question.
	for d := filepath.Dir(f.opts.Paths.ConfigFile); d != filepath.Clean(os.TempDir()) && d != "/"; d = filepath.Dir(d) {
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// An account that neither owns the files nor shares their group.
	f.opts.ServiceAccount = func() (*Account, error) {
		return &Account{Name: "gh-sks", UID: os.Getuid() + 1000, GIDs: []int{os.Getgid() + 1000}}, nil
	}
	r := Check(context.Background(), f.opts)
	assertProblem(t, r, "gh-sks cannot read "+f.opts.Paths.ConfigFile)
	assertProblem(t, r, "gh-sks cannot read "+settings)
}

func TestWithheldKeys(t *testing.T) {
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFWa6tCCZNV5XTkJcYzdBavUlXLoT+VVkO7zGoigj9/9"
	f := newFixture(t, "alice octocat from=10.8.0.0/16\nalice defunkt\n")
	f.cache(t, "alice", `#gh-sks-withheld from="10.8.0.0/16" `+key+" github:octocat\n"+
		"#gh-sks-withheld "+key+" github:defunkt\n")
	f.state(t, synced(time.Minute, map[string]*syncstate.User{"octocat": ok(time.Minute, 1), "defunkt": ok(time.Minute, 1)}))

	r := Check(context.Background(), f.opts)
	assertProblem(t, r, "alice <- octocat (from=10.8.0.0/16): 1 key(s) withheld because alice is also granted the same key under a different from= restriction")
	assertProblem(t, r, "alice <- defunkt: 1 key(s) withheld")
	for _, m := range r.Mappings {
		if m.Status != "withheld keys" || m.CachedKeys != 0 {
			t.Errorf("%s <- %s = %+v, want withheld keys", m.LinuxUser, m.GitHubUser, m)
		}
	}
}

func TestWithheldKeysDuringOutage(t *testing.T) {
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFWa6tCCZNV5XTkJcYzdBavUlXLoT+VVkO7zGoigj9/9"
	f := newFixture(t, "alice octocat from=10.8.0.0/16\nalice defunkt\n")
	f.cache(t, "alice", `#gh-sks-withheld from="10.8.0.0/16" `+key+" github:octocat\n"+
		"#gh-sks-withheld "+key+" github:defunkt\n")
	failed := func() *syncstate.User {
		return &syncstate.User{Result: syncstate.ResultError, LastAttempt: *at(time.Minute), LastSuccess: at(time.Hour), Error: "timeout"}
	}
	f.state(t, synced(time.Minute, map[string]*syncstate.User{"octocat": failed(), "defunkt": failed()}))

	r := Check(context.Background(), f.opts)
	assertProblem(t, r, "alice <- octocat (from=10.8.0.0/16): 1 key(s) withheld because alice is also granted the same key under a different from= restriction")
	assertProblem(t, r, "alice <- defunkt: 1 key(s) withheld")
}

func TestWithheldKeysCountDistinctKeys(t *testing.T) {
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFWa6tCCZNV5XTkJcYzdBavUlXLoT+VVkO7zGoigj9/9"
	f := newFixture(t, "alice octocat from=10.8.0.0/16\nalice defunkt\n")
	// The same withheld key twice under one grant, and a second GitHub key
	// that is missing from the cache.
	f.cache(t, "alice", `#gh-sks-withheld from="10.8.0.0/16" `+key+" github:octocat\n"+
		`#gh-sks-withheld from="10.8.0.0/16" `+key+" other-comment github:octocat\n"+
		"#gh-sks-withheld "+key+" github:defunkt\n")
	f.state(t, synced(time.Minute, map[string]*syncstate.User{"octocat": ok(time.Minute, 2), "defunkt": ok(time.Minute, 1)}))

	r := Check(context.Background(), f.opts)
	assertProblem(t, r, "alice <- octocat (from=10.8.0.0/16): 2 key(s) on GitHub but none cached")
	for _, m := range r.Mappings {
		want := map[string]string{"octocat": "missing keys", "defunkt": "withheld keys"}[m.GitHubUser]
		if m.Status != want {
			t.Errorf("%s <- %s status = %q, want %q", m.LinuxUser, m.GitHubUser, m.Status, want)
		}
	}
}

func TestChangedRestrictionNotYetSynced(t *testing.T) {
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFWa6tCCZNV5XTkJcYzdBavUlXLoT+VVkO7zGoigj9/9"
	f := newFixture(t, "alice octocat from=10.8.0.0/16\n")
	f.cache(t, "alice", key+" github:octocat\n") // synced before from= was added
	f.state(t, synced(time.Minute, map[string]*syncstate.User{"octocat": ok(time.Minute, 1)}))

	r := Check(context.Background(), f.opts)
	assertProblem(t, r, "alice <- octocat: 1 cached key(s) still authorize logins from any address, but the config now has a different from= restriction; run 'sudo gh-sks sync'")
	if len(r.Mappings) != 1 || r.Mappings[0].Status != "missing keys" || r.Mappings[0].CachedKeys != 0 {
		t.Errorf("mappings = %+v, want alice <- octocat missing keys", r.Mappings)
	}
}

func TestWithheldKeysInDamagedCache(t *testing.T) {
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFWa6tCCZNV5XTkJcYzdBavUlXLoT+VVkO7zGoigj9/9"
	f := newFixture(t, "alice octocat from=10.8.0.0/16\n")
	// The conflicting grant is gone, but a damaged line keeps the key back.
	f.cache(t, "alice", `#gh-sks-withheld from="10.8.0.0/16" `+key+" github:octocat\n"+
		`from="bad" `+key+" github:x\n")
	f.state(t, synced(time.Minute, map[string]*syncstate.User{"octocat": ok(time.Minute, 1)}))

	r := Check(context.Background(), f.opts)
	assertProblem(t, r, "alice <- octocat (from=10.8.0.0/16): 1 key(s) withheld because the cached keys for alice are damaged; run 'sudo gh-sks sync'")
	for _, p := range r.Problems {
		if strings.Contains(p, "different from= restriction") {
			t.Errorf("unexpected conflict problem: %q", p)
		}
	}
}

func TestRepeatedPairsKeepTheirOwnRestriction(t *testing.T) {
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFWa6tCCZNV5XTkJcYzdBavUlXLoT+VVkO7zGoigj9/9"
	// An expired restricted line must not lend its from= to the live one.
	f := newFixture(t, "alice octocat from=10.8.0.0/16 expires=2026-01-01T00:00:00Z\nalice octocat\n")
	f.cache(t, "alice", key+" github:octocat\n")
	f.state(t, synced(time.Minute, map[string]*syncstate.User{"octocat": ok(time.Minute, 1)}))

	r := Check(context.Background(), f.opts)
	for _, p := range r.Problems {
		if strings.Contains(p, "different from= restriction") || strings.Contains(p, "missing") {
			t.Errorf("unexpected problem: %q", p)
		}
	}
	var live *Mapping
	for i := range r.Mappings {
		if r.Mappings[i].From == "" {
			live = &r.Mappings[i]
		}
	}
	if len(r.Mappings) != 2 || live == nil || live.Status != "ok" || live.CachedKeys != 1 {
		t.Errorf("mappings = %+v, want the unrestricted grant ok with 1 key", r.Mappings)
	}
}

func TestMappingTableShowsFrom(t *testing.T) {
	f := newFixture(t, "alice octocat from=10.8.0.0/16\nalice octocat\n")
	f.state(t, synced(time.Minute, map[string]*syncstate.User{"octocat": ok(time.Minute, 0)}))
	out := render(t, Check(context.Background(), f.opts))
	for _, want := range []string{"FROM", "10.8.0.0/16", "any"} {
		if !strings.Contains(out, want) {
			t.Errorf("status output lacks %q:\n%s", want, out)
		}
	}
}

// An expired restricted grant whose pair another, unexpired line still
// grants keeps serving the keys cached under its restriction until a sync
// rewrites them, so status says so.
func TestExpiredGrantKeysStillServedThroughOtherLine(t *testing.T) {
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFWa6tCCZNV5XTkJcYzdBavUlXLoT+VVkO7zGoigj9/9"
	f := newFixture(t, "alice octocat from=10.8.0.0/16 expires=2026-01-01T00:00:00Z\nalice octocat from=10.9.0.0/16\n")
	f.cache(t, "alice", `from="10.8.0.0/16" `+key+" github:octocat\n")
	f.state(t, synced(time.Minute, map[string]*syncstate.User{"octocat": ok(time.Minute, 1)}))

	r := Check(context.Background(), f.opts)
	var expired *Mapping
	for i := range r.Mappings {
		if r.Mappings[i].From == "10.8.0.0/16" {
			expired = &r.Mappings[i]
		}
	}
	if expired == nil || expired.Status != "expired (keys still active)" || expired.CachedKeys != 1 {
		t.Errorf("mappings = %+v, want the expired grant's key reported as still active", r.Mappings)
	}
	if !slices.ContainsFunc(r.Problems, func(p string) bool { return strings.Contains(p, "grant expired") }) {
		t.Errorf("problems = %q, want the still-active key reported", r.Problems)
	}
}
