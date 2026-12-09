package check

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/BenDutton/gh-sks/internal/keycache"
	"github.com/BenDutton/gh-sks/internal/keysync"
)

var now = time.Date(2025, 6, 30, 15, 0, 0, 0, time.UTC)

func fixedNow() time.Time { return now }

func TestRunReportsProblems(t *testing.T) {
	in := strings.Join([]string{
		"# comment",     // 1
		"alice octocat", // 2
		"alice OctoCat expires=2025-06-30T15:00:00Z", // 3 duplicate + expired at now
		"alice",                            // 4
		"bob x until=2030-01-01T00:00:00Z", // 5
		"bob x expires=2030-01-01T00:00:00Z expires=2031-01-01T00:00:00Z", // 6
		"bob bad/name",             // 7
		"bob x expires=2030-01-01", // 8
		"bob x extra",              // 9
		"root octocat",             // 10
		"",                         // 11
	}, "\n")
	res, err := Run(context.Background(), strings.NewReader(in), Options{Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"f:3: warning: alice octocat is already mapped on line 2",
		"f:3: warning: grant for alice octocat expired at 2025-06-30T15:00:00Z",
		"f:4: error: expected <linux_user> <github_user> [key=value ...], got 1 field",
		`f:5: error: unknown field "until"`,
		`f:6: error: duplicate field "expires"`,
		`f:7: error: invalid github username "bad/name"`,
		`f:8: error: invalid expiration "2030-01-01": want an RFC 3339 timestamp such as 2025-06-30T17:00:00Z`,
		`f:9: error: unexpected field "extra": want key=value`,
		"f:10: warning: maps octocat to the root account",
	}
	var got []string
	for _, p := range res.Problems {
		got = append(got, p.Format("f"))
	}
	if !slices.Equal(got, want) {
		t.Errorf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if !res.Errors() {
		t.Error("Errors() = false")
	}
}

func TestRunCleanFile(t *testing.T) {
	res, err := Run(context.Background(), strings.NewReader("alice octocat\nbob defunkt expires=2030-01-01T00:00:00Z\n"), Options{Now: fixedNow})
	if err != nil || len(res.Problems) != 0 || res.Errors() {
		t.Errorf("Run = %+v, %v; want no problems", res.Problems, err)
	}
}

func TestRunLocalAccounts(t *testing.T) {
	users := map[string]*user.User{
		"alice": {Username: "alice", Uid: "1000", Gid: "1000"},
		"admin": {Username: "admin", Uid: "1001", Gid: "1001"},
		"toor":  {Username: "toor", Uid: "0", Gid: "0"},
		"root":  {Username: "root", Uid: "0", Gid: "0"},
	}
	var lookups int
	opts := Options{
		Now:   fixedNow,
		Local: true,
		LookupUser: func(name string) (*user.User, error) {
			lookups++
			if u, ok := users[name]; ok {
				return u, nil
			}
			return nil, user.UnknownUserError(name)
		},
		LookupGroup: func(name string) (*user.Group, error) {
			if name == "wheel" {
				return &user.Group{Name: "wheel", Gid: "10"}, nil
			}
			return nil, user.UnknownGroupError(name)
		},
	}
	opts.GroupIDs = func(u *user.User) ([]string, error) {
		if u.Username == "admin" {
			return []string{"1001", "10"}, nil
		}
		return []string{u.Gid}, nil
	}

	in := "alice octocat\nalice defunkt\nadmin octocat\ntoor octocat\nroot octocat\nmissing octocat\n"
	res, err := Run(context.Background(), strings.NewReader(in), opts)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		`f:3: warning: maps octocat to admin, a member of the privileged group "wheel"`,
		"f:4: warning: maps octocat to toor, which has user ID 0",
		"f:5: warning: maps octocat to the root account",
		`f:6: warning: Linux user "missing" does not exist on this machine`,
	}
	var got []string
	for _, p := range res.Problems {
		got = append(got, p.Format("f"))
	}
	if !slices.Equal(got, want) {
		t.Errorf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if lookups != 5 {
		t.Errorf("user lookups = %d, want 5 (one per distinct user)", lookups)
	}
	if res.Errors() {
		t.Error("warnings counted as errors")
	}

	opts.Local = false
	res, _ = Run(context.Background(), strings.NewReader(in), opts)
	if len(res.Problems) != 1 || res.Problems[0].Line != 5 {
		t.Errorf("without Local: %+v, want only the root warning", res.Problems)
	}
}

func TestRunReportsIncompleteLocalChecks(t *testing.T) {
	ioErr := errors.New("ldap unreachable")
	opts := Options{
		Now:   fixedNow,
		Local: true,
		LookupUser: func(name string) (*user.User, error) {
			switch name {
			case "flaky":
				return nil, ioErr
			case "wheelprimary":
				return &user.User{Username: name, Uid: "1002", Gid: "10"}, nil
			}
			return &user.User{Username: name, Uid: "1000", Gid: "1000"}, nil
		},
		LookupGroup: func(name string) (*user.Group, error) {
			if name == "sudo" {
				return nil, ioErr
			}
			return &user.Group{Name: name, Gid: "10"}, nil
		},
		GroupIDs: func(*user.User) ([]string, error) { return nil, ioErr },
	}
	res, err := Run(context.Background(), strings.NewReader("flaky octocat\nalice octocat\nwheelprimary octocat\n"), opts)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		`f:1: warning: could not look up Linux user "flaky": ldap unreachable`,
		`f:2: warning: could not check whether alice is in a privileged group: looking up group "sudo": ldap unreachable; listing groups: ldap unreachable`,
		// The primary group is known even when listing groups fails.
		`f:3: warning: maps octocat to wheelprimary, a member of the privileged group "wheel"`,
	}
	var got []string
	for _, p := range res.Problems {
		got = append(got, p.Format("f"))
	}
	if !slices.Equal(got, want) {
		t.Errorf("problems:\n%q\nwant:\n%q", got, want)
	}
}

func TestFormatEscapesControlCharacters(t *testing.T) {
	res, err := Run(context.Background(), strings.NewReader("alice\x1b[2J octocat\nalice\x1b[2J octocat\n"), Options{Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Problems) != 1 {
		t.Fatalf("problems = %+v", res.Problems)
	}
	got := res.Problems[0].Format("f\r")
	if want := `f\x0d:2: warning: alice\x1b[2J octocat is already mapped on line 1`; got != want {
		t.Errorf("Format = %q, want %q", got, want)
	}
}

func TestNSSLookups(t *testing.T) {
	if _, err := exec.LookPath("getent"); err != nil {
		t.Skip("getent not installed")
	}
	// getent must not mistake its arguments for keys in POSIX mode.
	t.Setenv("POSIXLY_CORRECT", "1")
	u, err := nssLookupUser(context.Background(), "root")
	if err != nil || u.Uid != "0" {
		t.Fatalf("nssLookupUser(root) = %+v, %v", u, err)
	}
	if gids, err := nssGroupIDs(context.Background(), u); err != nil || !slices.Contains(gids, "0") {
		t.Errorf("nssGroupIDs(root) = %v, %v", gids, err)
	}
	var unknown user.UnknownUserError
	if _, err := nssLookupUser(context.Background(), "gh-sks-no-such-user"); !errors.As(err, &unknown) {
		t.Errorf("missing user err = %v, want UnknownUserError", err)
	}
	var unknownGroup user.UnknownGroupError
	if _, err := nssLookupGroup(context.Background(), "gh-sks-no-such-group"); !errors.As(err, &unknownGroup) {
		t.Errorf("missing group err = %v, want UnknownGroupError", err)
	}
	if g, err := nssLookupGroup(context.Background(), "root"); err != nil || g.Gid != "0" {
		t.Errorf("nssLookupGroup(root) = %+v, %v", g, err)
	}
}

func TestRunStopsWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	lookups := 0
	opts := Options{
		Now:   fixedNow,
		Local: true,
		LookupUser: func(name string) (*user.User, error) {
			lookups++
			cancel() // as if SIGTERM arrived during the first lookup
			return nil, errors.New("signal: killed")
		},
	}
	_, err := Run(ctx, strings.NewReader("alice octocat\nbob octocat\n"), opts)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("Run err = %v, want context.Canceled", err)
	}
	if lookups != 1 {
		t.Errorf("lookups = %d, want 1 (stop after cancellation)", lookups)
	}
}

// Without getent and id, the local files still answer, but what they can't
// confirm is reported as unverified rather than as missing or clean.
func TestNSSFallbackWithoutTools(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	ctx := context.Background()
	if u, err := nssLookupUser(ctx, "root"); err != nil || u.Uid != "0" {
		t.Errorf("nssLookupUser(root) = %+v, %v", u, err)
	}
	var unknown user.UnknownUserError
	if _, err := nssLookupUser(ctx, "gh-sks-no-such-user"); err == nil || errors.As(err, &unknown) {
		t.Errorf("missing user err = %v, want an unverified error, not UnknownUserError", err)
	}
	var unknownGroup user.UnknownGroupError
	if _, err := nssLookupGroup(ctx, "gh-sks-no-such-group"); err == nil || errors.As(err, &unknownGroup) {
		t.Errorf("missing group err = %v, want an unverified error, not UnknownGroupError", err)
	}
	if _, err := nssGroupIDs(ctx, &user.User{Username: "root", Uid: "0", Gid: "0"}); err == nil {
		t.Error("nssGroupIDs without id: want an error saying only local files were checked")
	}
}

type keyFetcher struct{}

func (keyFetcher) Keys(_ context.Context, gh string) ([]string, error) {
	return []string{"ssh-ed25519 K" + gh}, nil
}

// TestMatchesSync runs check and a real sync on the same fixtures and
// requires the mappings check accepts (less expired ones, which check only
// warns about) to be exactly the ones sync puts in the cache.
func TestMatchesSync(t *testing.T) {
	fixtures, err := filepath.Glob("testdata/*")
	if err != nil || len(fixtures) == 0 {
		t.Fatalf("no fixtures: %v", err)
	}
	for _, fixture := range fixtures {
		t.Run(filepath.Base(fixture), func(t *testing.T) {
			data, err := os.ReadFile(fixture)
			if err != nil {
				t.Fatal(err)
			}
			res, err := Run(context.Background(), strings.NewReader(string(data)), Options{Now: fixedNow})
			if err != nil {
				t.Fatal(err)
			}
			var fromCheck []string
			errLines := map[int]bool{}
			for _, p := range res.Problems {
				if p.Severity == Error {
					errLines[p.Line] = true
				}
			}
			for i, m := range res.File.Mappings {
				if errLines[res.File.Lines[i]] {
					t.Errorf("line %d is both a mapping and an error", res.File.Lines[i])
				}
				if !m.Expired(now) {
					fromCheck = append(fromCheck, m.LinuxUser+" "+m.GitHubUser)
				}
			}
			if len(errLines)+len(res.File.Mappings) != countMappingLines(string(data)) {
				t.Errorf("check classified %d errors + %d mappings, file has %d non-comment lines",
					len(errLines), len(res.File.Mappings), countMappingLines(string(data)))
			}

			dir := t.TempDir()
			cache := keycache.Cache{Dir: filepath.Join(dir, "keys"), UID: -1, GID: -1}
			var logs strings.Builder
			err = keysync.Run(context.Background(), keysync.Options{
				ConfigPath: fixture,
				Cache:      cache,
				LockPath:   filepath.Join(dir, "lock"),
				Fetcher:    keyFetcher{},
				Logger:     slog.New(slog.NewTextHandler(&logs, nil)),
				Out:        io.Discard,
				Now:        fixedNow,
			})
			if err != nil {
				t.Fatal(err)
			}
			var fromSync []string
			entries, err := os.ReadDir(cache.Dir)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
			for _, e := range entries {
				b, err := cache.Read(e.Name())
				if err != nil {
					t.Fatal(err)
				}
				for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
					for _, f := range strings.Fields(line) {
						if gh, ok := strings.CutPrefix(f, "github:"); ok {
							fromSync = append(fromSync, e.Name()+" "+gh)
						}
					}
				}
			}

			slices.Sort(fromCheck)
			fromCheck = slices.Compact(fromCheck)
			slices.Sort(fromSync)
			if !slices.Equal(fromCheck, fromSync) {
				t.Errorf("check accepts %q, sync used %q", fromCheck, fromSync)
			}
			// Every line check calls an error is one sync logs as skipped.
			for line := range errLines {
				if !strings.Contains(logs.String(), "Skipping malformed config line\" line="+strconv.Itoa(line)+" ") {
					t.Errorf("sync did not report malformed line %d:\n%s", line, logs.String())
				}
			}
		})
	}
}

func countMappingLines(s string) int {
	n := 0
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			n++
		}
	}
	return n
}

func TestRunReportsFromProblems(t *testing.T) {
	in := strings.Join([]string{
		"vpn octocat from=10.8.0.0/16,203.0.113.7", // 1
		"vpn octocat from=203.0.113.7,10.8.0.0/16", // 2 same restriction, reordered
		"vpn octocat from=10.9.0.0/16",             // 3 different restriction
		"vpn defunkt",                              // 4
		"vpn defunkt from=10.8.0.0/16",             // 5 restricted vs unrestricted
		"vpn ghost from=bastion.example.com",       // 6
		"vpn mona from=10.8.0.1/16",                // 7
		"",
	}, "\n")
	res, err := Run(context.Background(), strings.NewReader(in), Options{Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"f:2: warning: vpn octocat is already mapped on line 1",
		"f:3: warning: vpn octocat is already mapped on line 1 with a different from= restriction; sync serves neither line's keys",
		"f:5: warning: vpn defunkt is already mapped on line 4 with a different from= restriction; sync serves neither line's keys",
		`f:6: error: invalid source address "bastion.example.com": want an IPv4/IPv6 address or CIDR range; hostnames are not supported`,
		`f:7: error: invalid source address "10.8.0.1/16": host bits are set; did you mean 10.8.0.0/16?`,
	}
	var got []string
	for _, p := range res.Problems {
		got = append(got, p.Format("f"))
	}
	if !slices.Equal(got, want) {
		t.Errorf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// Sync drops expired lines before comparing restrictions, so an expired
// duplicate is an ordinary duplicate, in either order.
func TestRunFromConflictsIgnoreExpiredLines(t *testing.T) {
	in := strings.Join([]string{
		"a x from=10.8.0.0/16 expires=2025-06-01T00:00:00Z", // 1 expired
		"a x", // 2 live, unrestricted
		"b y", // 3 live
		"b y expires=2025-06-01T00:00:00Z from=10.8.0.0/16", // 4 expired
		"c z expires=2025-06-01T00:00:00Z",                  // 5 expired
		"c z from=10.8.0.0/16",                              // 6 live
		"c z",                                               // 7 live, conflicts with 6
		"",
	}, "\n")
	res, err := Run(context.Background(), strings.NewReader(in), Options{Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"f:1: warning: grant for a x expired at 2025-06-01T00:00:00Z",
		"f:2: warning: a x is already mapped on line 1",
		"f:4: warning: b y is already mapped on line 3",
		"f:4: warning: grant for b y expired at 2025-06-01T00:00:00Z",
		"f:5: warning: grant for c z expired at 2025-06-01T00:00:00Z",
		"f:6: warning: c z is already mapped on line 5",
		"f:7: warning: c z is already mapped on line 6 with a different from= restriction; sync serves neither line's keys",
	}
	var got []string
	for _, p := range res.Problems {
		got = append(got, p.Format("f"))
	}
	if !slices.Equal(got, want) {
		t.Errorf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestRunReportsConflictingPins(t *testing.T) {
	in := "alice octocat id=1\nalice octocat\nalice octocat id=2\nbob octocat id=2\n"
	res, err := Run(context.Background(), strings.NewReader(in), Options{Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Errors() {
		t.Error("Errors() = false, want conflicting pins to fail the check")
	}
	want := "f:3: error: alice octocat is pinned to GitHub ID 1 on line 1 but to 2 here; sync drops its keys until the pins agree"
	var got []string
	for _, p := range res.Problems {
		got = append(got, p.Format("f"))
	}
	if !slices.Contains(got, want) || slices.ContainsFunc(got, func(s string) bool { return strings.HasPrefix(s, "f:4:") }) {
		t.Errorf("problems:\n%s\nwant %q and nothing on line 4", strings.Join(got, "\n"), want)
	}
}
