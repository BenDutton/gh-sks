// Command gh-sks lets GitHub users log in over SSH with their GitHub public
// keys. A systemd timer caches keys from github.com/<user>.keys and sshd reads
// the cache at login through AuthorizedKeysCommand.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math/rand/v2"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/BenDutton/gh-sks/internal/attribution"
	"github.com/BenDutton/gh-sks/internal/check"
	"github.com/BenDutton/gh-sks/internal/config"
	"github.com/BenDutton/gh-sks/internal/github"
	"github.com/BenDutton/gh-sks/internal/keycache"
	"github.com/BenDutton/gh-sks/internal/keysync"
	"github.com/BenDutton/gh-sks/internal/selfupdate"
	"github.com/BenDutton/gh-sks/internal/setup"
	"github.com/BenDutton/gh-sks/internal/status"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const usage = `Usage: gh-sks <command> [arguments]

Let GitHub users log in over SSH using the public keys on their GitHub account.

Commands:
  add [--repin] <linux_user> <github_user> [--expires <time>] [--from <addresses>]
                                      Allow a GitHub user to log in as a Linux user,
                                      optionally until an RFC 3339 time such as
                                      2025-06-30T17:00:00Z, and only from IPv4/IPv6
                                      addresses or CIDR ranges such as
                                      10.8.0.0/16,203.0.113.7. --repin moves an
                                      existing pin to the account that holds
                                      the name now
  remove <linux_user> <github_user>   Remove a mapping
  pin <linux_user> <github_user> | --all
                                      Pin existing mappings to their GitHub user ID
  list                                List configured mappings
  check [--strict] [--quiet] [--no-local] [<file>|-]
                                      Validate a mapping file without applying it
  sync [--dry-run]                    Refresh cached keys from GitHub now
  keys <linux_user>                   Print cached keys (used by sshd)
  status                              Show sync, cached key, timer and sshd health
  who <fingerprint>                   Show who owns a SHA256 key fingerprint
  logins [--since <time>]             Show recent SSH logins with their GitHub users
  install                             Install or repair the system integration
  update                              Update to the latest release
  uninstall                           Remove gh-sks from this system
  version                             Print the version
  help                                Show this help
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

type app struct {
	paths  setup.Paths
	stdout io.Writer
	stderr io.Writer
	log    *slog.Logger
	clock  func() time.Time // defaults to time.Now
	github userLookup       // defaults to the GitHub API
	// journal runs journalctl; nil runs the real command.
	journal attribution.RunFunc

	// Used by check; nil means os.Stdin and os/user.
	stdin       io.Reader
	lookupUser  func(string) (*user.User, error)
	lookupGroup func(string) (*user.Group, error)
	groupIDs    func(*user.User) ([]string, error)
}

// userLookup finds the account that holds a GitHub username.
type userLookup interface {
	LookupUser(ctx context.Context, name, etag string) (github.UserLookup, error)
}

func (a *app) lookup() userLookup {
	if a.github != nil {
		return a.github
	}
	return github.New("gh-sks/" + version)
}

// githubID returns the ID of the account that currently holds githubUser.
func (a *app) githubID(ctx context.Context, githubUser string) (int64, error) {
	u, err := a.lookup().LookupUser(ctx, githubUser, "")
	switch {
	case errors.Is(err, github.ErrNotFound):
		return 0, githubUserNotFound(githubUser)
	case errors.Is(err, github.ErrRateLimited):
		return 0, fmt.Errorf("looking up GitHub user %s: %w; try again later", githubUser, err)
	case err != nil:
		return 0, fmt.Errorf("looking up GitHub user %s: %w", githubUser, err)
	}
	return u.ID, nil
}

// githubUserNotFound is a lookup's 404, which says nothing about the API's
// health.
type githubUserNotFound string

func (e githubUserNotFound) Error() string { return "GitHub user " + string(e) + " not found" }
func (e githubUserNotFound) Unwrap() error { return github.ErrNotFound }

func (a *app) now() time.Time {
	if a.clock != nil {
		return a.clock()
	}
	return time.Now()
}

type usageError string

func (e usageError) Error() string { return string(e) }

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	a := &app{
		paths:  setup.Default,
		stdout: stdout,
		stderr: stderr,
		log:    newLogger(stderr),
	}
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}

	cmd, rest := args[0], args[1:]
	var err error
	switch cmd {
	case "add":
		err = a.add(ctx, rest)
	case "remove":
		err = a.remove(ctx, rest)
	case "pin":
		err = a.pin(ctx, rest)
	case "list":
		err = a.list(rest)
	case "check":
		err = a.check(ctx, rest)
	case "sync":
		err = a.sync(ctx, rest)
	case "keys":
		err = a.keys(rest)
	case "status":
		err = a.status(ctx, rest)
	case "who":
		err = a.who(ctx, rest)
	case "logins":
		err = a.logins(ctx, rest)
	case "install":
		err = a.install(ctx, rest)
	case "update":
		err = a.update(ctx, rest)
	case "uninstall":
		err = a.uninstall(ctx, rest)
	case "version":
		fmt.Fprintf(stdout, "gh-sks %s\n", version)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
	default:
		err = usageError(fmt.Sprintf("unknown command %q\n\n%s", cmd, usage))
	}

	return exitCode(a, err)
}

// exitCode reports err and returns the process exit status for it.
func exitCode(a *app, err error) int {
	var ue usageError
	var es exitStatus
	switch {
	case err == nil:
		return 0
	case errors.As(err, &es):
		return int(es)
	case errors.As(err, &ue):
		fmt.Fprintf(a.stderr, "gh-sks: %v\n", err)
		return 2
	case errors.Is(err, errUnhealthy), errors.Is(err, errNoMatch):
		return 1
	case errors.Is(err, keysync.ErrLocked):
		a.log.Warn(err.Error())
		return 1
	default:
		a.log.Error(err.Error())
		return 1
	}
}

// exitStatus ends the command with that status. The command has already
// reported whatever it needed to.
type exitStatus int

func (e exitStatus) Error() string { return fmt.Sprintf("exit status %d", int(e)) }

// geteuid is replaced in tests.
var geteuid = os.Geteuid

func requireRoot(cmd string) error {
	if geteuid() != 0 {
		return fmt.Errorf("'gh-sks %s' must be run as root (use sudo)", cmd)
	}
	return nil
}

func noArgs(cmd string, args []string) error {
	if len(args) != 0 {
		return usageError("usage: gh-sks " + cmd)
	}
	return nil
}

func mappingArgs(cmd string, args []string) (config.Mapping, error) {
	if len(args) != 2 {
		return config.Mapping{}, usageError(fmt.Sprintf("usage: gh-sks %s <linux_user> <github_user>", cmd))
	}
	m, err := config.NewMapping(args[0], args[1])
	if err != nil {
		return config.Mapping{}, usageError(err.Error())
	}
	return m, nil
}

const addUsage = usageError("usage: gh-sks add [--repin] <linux_user> <github_user> [--expires <RFC 3339 time>] [--from <addresses>]")

// addArgs parses add's arguments. --repin, --expires and --from may appear
// before or after the positional arguments, the last two as "--flag X" or
// "--flag=X".
func (a *app) addArgs(args []string) (m config.Mapping, repin bool, err error) {
	var pos []string
	flags := map[string]string{}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--repin" || arg == "-repin" {
			if repin {
				return config.Mapping{}, false, addUsage
			}
			repin = true
			continue
		}
		name, val, hasVal := strings.Cut(arg, "=")
		name = strings.TrimPrefix(strings.TrimPrefix(name, "-"), "-")
		if !strings.HasPrefix(arg, "-") || (name != "expires" && name != "from") {
			if strings.HasPrefix(arg, "-") {
				return config.Mapping{}, false, addUsage
			}
			pos = append(pos, arg)
			continue
		}
		if _, dup := flags[name]; dup {
			return config.Mapping{}, false, addUsage
		}
		if !hasVal {
			if i+1 >= len(args) {
				return config.Mapping{}, false, addUsage
			}
			i++
			val = args[i]
		}
		flags[name] = val
	}
	if len(pos) != 2 {
		return config.Mapping{}, false, addUsage
	}
	m, err = config.NewMapping(pos[0], pos[1])
	if err != nil {
		return config.Mapping{}, false, usageError(err.Error())
	}
	if from, ok := flags["from"]; ok {
		if m.From, err = config.ParseFrom(from); err != nil {
			return config.Mapping{}, false, usageError(err.Error())
		}
	}
	if expires, ok := flags["expires"]; ok {
		if m.Expires, err = config.ParseExpiry(expires); err != nil {
			return config.Mapping{}, false, usageError(err.Error())
		}
		if m.Expired(a.now()) {
			return config.Mapping{}, false, usageError(fmt.Sprintf("expiration %s is not in the future", config.FormatExpiry(m.Expires)))
		}
	}
	return m, repin, nil
}

func (a *app) add(ctx context.Context, args []string) error {
	m, repin, err := a.addArgs(args)
	if err != nil {
		return err
	}
	if err := requireRoot("add"); err != nil {
		return err
	}
	if _, err := user.Lookup(m.LinuxUser); err != nil {
		a.log.Warn("Linux user does not exist on this system", "linux_user", m.LinuxUser)
	}
	// Pin the mapping to the account that holds the name now, so a later
	// owner of the name never inherits its access. Never write an unpinned
	// mapping because GitHub could not be reached.
	if m.ID, err = a.githubID(ctx, m.GitHubUser); err != nil {
		return err
	}
	addFn := config.Add
	if repin {
		addFn = config.Repin
	}
	var res config.AddResult
	err = a.withCacheLock(ctx, func() error {
		prev := a.currentPin(m)
		var err error
		if res, err = addFn(a.paths.ConfigFile, m); err != nil || !repin {
			return err
		}
		if prev != 0 && prev != m.ID && a.paths.CacheDir != "" {
			// The pin moved to another account: the previous account's
			// cached keys, tagged or accepted before pinning, must stop
			// working now, not only after the next successful sync.
			if err := a.asCacheOwner(func() error { return keysync.RevokeOtherAccounts(a.cache(), m) }); err != nil {
				return fmt.Errorf("repinned %s, but revoking the previous account's cached keys failed: %w; run 'sudo gh-sks sync' or delete %s",
					m, err, filepath.Join(a.paths.CacheDir, m.LinuxUser))
			}
		}
		// An explicit repin overrides any recent rejection, even when the
		// pin value is unchanged: have the next sync check again.
		if err := a.asCacheOwner(func() error {
			return keysync.ForgetIDCheck(a.idStatePath(), m.GitHubUser, a.cache().UID, a.cache().GID)
		}); err != nil {
			a.log.Warn("Could not clear the stored GitHub user ID check; the next sync may reuse it for up to an hour", "err", err)
		}
		return nil
	})
	var pce *config.PinChangedError
	if errors.As(err, &pce) {
		// The name changed hands. Granting the new account access must be a
		// deliberate choice, not a side effect of changing an expiration.
		return fmt.Errorf("%w; nothing was changed. If the new account should have access, run: %s",
			err, config.AddCommand(m.LinuxUser, m.GitHubUser, m.Expires, m.From, true))
	}
	if err != nil {
		return err
	}
	attrs := []any{"linux_user", m.LinuxUser, "github_user", m.GitHubUser, "github_id", m.ID, "expires", expiresText(m.Expires), "from", fromText(m.From)}
	switch res {
	case config.Unchanged:
		a.log.Warn("Mapping already exists", attrs...)
		return nil
	case config.Updated:
		a.log.Info("Updated mapping", attrs...)
	default:
		a.log.Info("Added mapping", attrs...)
	}
	a.log.Info("Run 'sudo gh-sks sync' to apply now, or wait for the next scheduled sync")
	return nil
}

func (a *app) remove(ctx context.Context, args []string) error {
	m, err := mappingArgs("remove", args)
	if err != nil {
		return err
	}
	if err := requireRoot("remove"); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, removeLockTimeout)
	defer cancel()
	opts := keysync.RemoveOptions{
		ConfigPath:    a.paths.ConfigFile,
		Cache:         a.cache(),
		CacheLockPath: a.paths.CacheLock,
		HistoryPath:   a.paths.HistoryFile,
		Logger:        a.log,
	}
	// The cache tree is writable by the service account, so never touch it
	// with root credentials: a compromised service account could plant
	// links there pointing at root-only files.
	if opts.Cache.UID >= 0 && opts.Cache.GID >= 0 {
		uid, gid := opts.Cache.UID, opts.Cache.GID
		opts.AsCacheOwner = func(fn func() error) error { return asUser(uid, gid, fn) }
	}
	removed, err := keysync.Remove(ctx, opts, m)
	var re *keysync.RevokeError
	switch {
	case errors.As(err, &re):
		a.log.Error("Removed mapping, but its cached keys are still valid: access has NOT been revoked",
			"linux_user", m.LinuxUser, "github_user", m.GitHubUser, "err", re.Err)
		return fmt.Errorf("fix the error above and run 'sudo gh-sks sync', or delete %s to revoke access",
			filepath.Join(a.paths.CacheDir, m.LinuxUser))
	case isNotExistAt(err, a.paths.ConfigFile):
		return fmt.Errorf("config file not found: %s", a.paths.ConfigFile)
	case err != nil:
		return err
	case !removed:
		return fmt.Errorf("mapping not found: %s", m)
	}
	a.log.Info("Removed mapping and revoked its cached keys", "linux_user", m.LinuxUser, "github_user", m.GitHubUser)
	return nil
}

// isNotExistAt reports whether err says that path itself does not exist,
// as opposed to some other file, such as a lock in a missing state
// directory, whose error should be shown as is.
func isNotExistAt(err error, path string) bool {
	var pe *fs.PathError
	return errors.As(err, &pe) && pe.Path == path && errors.Is(pe.Err, fs.ErrNotExist)
}

// removeLockTimeout bounds how long 'remove' waits for a sync to finish
// writing the cache. Syncs only hold the lock for local file writes.
const removeLockTimeout = 30 * time.Second

const pinUsage = usageError("usage: gh-sks pin <linux_user> <github_user> | --all")

// pin records GitHub user IDs on existing unpinned mappings. It never
// changes a mapping that is already pinned.
func (a *app) pin(ctx context.Context, args []string) error {
	var only *config.Mapping
	switch {
	case len(args) == 1 && (args[0] == "--all" || args[0] == "-all"):
	case len(args) == 2:
		m, err := config.NewMapping(args[0], args[1])
		if err != nil {
			return usageError(err.Error())
		}
		only = &m
	default:
		return pinUsage
	}
	if err := requireRoot("pin"); err != nil {
		return err
	}
	cfg, err := config.Load(a.paths.ConfigFile)
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("config file not found: %s", a.paths.ConfigFile)
	}
	if err != nil {
		return err
	}

	ids := map[string]int64{}
	var errs []error
	found := false
	var alreadyPinned []config.Mapping
	var names []string
	for _, m := range cfg.Mappings {
		if only != nil && !m.Equal(*only) {
			continue
		}
		found = true
		if m.Pinned() {
			alreadyPinned = append(alreadyPinned, m)
			continue
		}
		if !slices.Contains(names, m.GitHubUser) {
			names = append(names, m.GitHubUser)
		}
	}
	// Look names up in random order, so a few that keep failing cannot
	// stop every run before it reaches the rest.
	rand.Shuffle(len(names), func(i, j int) { names[i], names[j] = names[j], names[i] })
	failures := 0
	var stopped error
	for _, name := range names {
		if stopped != nil {
			break
		}
		id, err := a.githubID(ctx, name)
		if err != nil {
			errs = append(errs, err)
			a.log.Error("Could not pin mapping", "github_user", name, "err", err)
			ids[name] = 0
			// A rate limit, network failure or cancellation affects every
			// lookup, as do several failed responses in a row: leave the
			// rest unpinned for a later run rather than wait on each.
			switch {
			case errors.Is(err, github.ErrNotFound):
				failures = 0
			case github.SharedFailure(err):
				stopped = err
			default:
				if failures++; failures >= 3 {
					stopped = err
				}
			}
			continue
		}
		failures = 0
		ids[name] = id
	}
	if only != nil && !found {
		return fmt.Errorf("mapping not found: %s", *only)
	}
	if stopped != nil {
		a.log.Warn("Stopped looking up GitHub users after a failure; mappings not looked up stay unpinned. Run 'sudo gh-sks pin --all' again later")
	}

	var pinned []config.Mapping
	var conflicts []*config.PinChangedError
	err = a.withCacheLock(ctx, func() error {
		var err error
		pinned, conflicts, err = config.Pin(a.paths.ConfigFile, func(m config.Mapping) int64 {
			if only != nil && !m.Equal(*only) {
				return 0
			}
			return ids[m.GitHubUser]
		})
		return err
	})
	if err != nil {
		return err
	}
	for _, m := range pinned {
		a.log.Info("Pinned mapping", "linux_user", m.LinuxUser, "github_user", m.GitHubUser, "github_id", m.ID)
	}
	for _, c := range conflicts {
		// Another line already pins this pair to a different account.
		a.log.Error("Not pinning duplicate mapping line", "err", c,
			"fix", repinFix(cfg.Mappings, c.Mapping))
		errs = append(errs, c)
	}
	n := len(pinned)
	switch {
	case n == 0 && len(errs) == 0 && only != nil && len(alreadyPinned) > 0:
		m := alreadyPinned[0]
		a.log.Info("Already pinned; to pin it to the account that holds the name now, run the fix",
			"github_id", m.ID, "fix", repinFix(cfg.Mappings, m))
	case n == 0 && len(errs) == 0 && len(alreadyPinned) > 0:
		a.log.Info("All mappings are already pinned. To pin one to the account that holds the name now, run 'sudo gh-sks add --repin <linux_user> <github_user>', with --expires and --from to keep an expiration and source restriction")
	case n == 0 && len(errs) == 0:
		a.log.Info("No mappings to pin")
	}
	return errors.Join(errs...)
}

func (a *app) list(args []string) error {
	if err := noArgs("list", args); err != nil {
		return err
	}
	cfg, err := config.Load(a.paths.ConfigFile)
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("config file not found: %s", a.paths.ConfigFile)
	}
	if err != nil {
		return err
	}
	if len(cfg.Mappings) == 0 {
		fmt.Fprintln(a.stdout, "No mappings configured.")
		return nil
	}
	tw := tabwriter.NewWriter(a.stdout, 0, 0, 2, ' ', 0)
	now := a.now()
	fmt.Fprintln(tw, "LINUX USER\tGITHUB USER\tGITHUB ID\tEXPIRES\tFROM")
	for _, m := range cfg.Mappings {
		exp := expiresText(m.Expires)
		if m.Expired(now) {
			exp += " (expired)"
		}
		id := "unpinned"
		if m.Pinned() {
			id = strconv.FormatInt(m.ID, 10)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", m.LinuxUser, m.GitHubUser, id, exp, fromText(m.From))
	}
	return tw.Flush()
}

func fromText(from string) string {
	if from == "" {
		return "any"
	}
	return from
}

const checkUsage = usageError("usage: gh-sks check [--strict] [--quiet] [--no-local] [<file>|-]")

// check validates a mapping file with the same parser as sync. It exits 1
// for errors (and for warnings with --strict) and 2 if the file can't be
// read. It needs no root and touches nothing but the file it reads.
func (a *app) check(ctx context.Context, args []string) error {
	var strict, quiet, noLocal, badArgs bool
	var pos []string
	for _, arg := range args {
		switch arg {
		case "--strict", "-strict":
			strict = true
		case "--quiet", "-quiet", "-q":
			quiet = true
		case "--no-local", "-no-local":
			noLocal = true
		default:
			if arg != "-" && strings.HasPrefix(arg, "-") {
				badArgs = true
			}
			pos = append(pos, arg)
		}
	}
	if badArgs || len(pos) > 1 {
		if quiet {
			return exitStatus(2)
		}
		return checkUsage
	}
	path := a.paths.ConfigFile
	if len(pos) == 1 {
		path = pos[0]
	}

	name, in := path, io.Reader(nil)
	if path == "-" {
		name, in = "<stdin>", a.stdin
		if in == nil {
			in = os.Stdin
		}
	} else {
		fh, err := os.Open(path)
		if err != nil {
			if !quiet {
				fmt.Fprintf(a.stderr, "gh-sks: %v\n", err)
			}
			return exitStatus(2)
		}
		defer fh.Close()
		in = fh
	}

	// main catches SIGINT and SIGTERM to cancel ctx, so a read blocked on a
	// terminal or pipe must give way to it rather than wait for EOF. The
	// input is parsed as it is read, so the parser's line-length limit
	// still applies to an endless stream.
	res, err := runCancellable(ctx, func() (check.Result, error) {
		return check.Run(ctx, in, check.Options{
			Now:         a.now,
			Local:       !noLocal,
			LookupUser:  a.lookupUser,
			LookupGroup: a.lookupGroup,
			GroupIDs:    a.groupIDs,
		})
	})
	if err != nil {
		if !quiet {
			fmt.Fprintf(a.stderr, "gh-sks: reading %s: %v\n", name, err)
		}
		return exitStatus(2)
	}
	if !quiet {
		for _, p := range res.Problems {
			fmt.Fprintln(a.stdout, p.Format(name))
		}
	}
	if res.Errors() || (strict && len(res.Problems) > 0) {
		return exitStatus(1)
	}
	return nil
}

// runCancellable runs f, or returns ctx's error as soon as it is done. If
// f is still blocked in a read then, it is abandoned; the process is about
// to exit.
func runCancellable[T any](ctx context.Context, f func() (T, error)) (T, error) {
	type result struct {
		v   T
		err error
	}
	ch := make(chan result, 1)
	go func() {
		v, err := f()
		ch <- result{v, err}
	}()
	select {
	case res := <-ch:
		return res.v, res.err
	case <-ctx.Done():
		var zero T
		return zero, ctx.Err()
	}
}

func expiresText(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return config.FormatExpiry(t)
}

// withCacheLock runs fn, a config write that changes pins, under the cache
// lock a sync holds while it re-reads the config and commits, so the sync
// never commits keys checked under an older pin. The lock is taken with the
// cache owner's credentials, like remove does. Without an installed state
// directory there is no sync to race with.
func (a *app) withCacheLock(ctx context.Context, fn func() error) error {
	if a.paths.CacheLock == "" {
		return fn()
	}
	if _, err := os.Stat(filepath.Dir(a.paths.CacheLock)); errors.Is(err, fs.ErrNotExist) {
		return fn()
	}
	ctx, cancel := context.WithTimeout(ctx, removeLockTimeout)
	defer cancel()
	c := a.cache()
	var unlock func()
	err := a.asCacheOwner(func() error {
		var err error
		unlock, err = keysync.LockCache(ctx, a.paths.CacheLock, c.UID, c.GID)
		return err
	})
	if err != nil {
		return fmt.Errorf("waiting for a running sync to finish: %w", err)
	}
	defer unlock()
	return fn()
}

// currentPin returns the GitHub user ID m's pair is pinned to in the
// config, or 0 if it is not pinned (or the config cannot be read).
func (a *app) currentPin(m config.Mapping) int64 {
	cfg, err := config.Load(a.paths.ConfigFile)
	if err != nil {
		return 0
	}
	for _, c := range cfg.Mappings {
		if c.Equal(m) && c.Pinned() {
			return c.ID
		}
	}
	return 0
}

// asCacheOwner runs fn with the credentials of the account that owns the
// service-writable state tree, so root never follows links planted there.
func (a *app) asCacheOwner(fn func() error) error {
	if c := a.cache(); c.UID >= 0 && c.GID >= 0 {
		return asUser(c.UID, c.GID, fn)
	}
	return fn()
}

// idStatePath is where sync stores GitHub user ID checks.
func (a *app) idStatePath() string {
	if a.paths.StateDir == "" {
		return ""
	}
	return filepath.Join(a.paths.StateDir, "github_ids.json")
}

func (a *app) cache() keycache.Cache {
	c := keycache.Cache{Dir: a.paths.CacheDir, UID: -1, GID: -1}
	// When root runs a manual sync, keep files owned by the service account
	// so the timer can keep updating them.
	if os.Geteuid() == 0 {
		if u, err := user.Lookup(setup.ServiceUser); err == nil {
			c.UID, _ = strconv.Atoi(u.Uid)
			c.GID, _ = strconv.Atoi(u.Gid)
		}
	}
	return c
}

func (a *app) sync(ctx context.Context, args []string) error {
	const syncUsage = usageError("usage: gh-sks sync [--dry-run]")
	fset := flag.NewFlagSet("sync", flag.ContinueOnError)
	fset.SetOutput(io.Discard)
	dryRun := fset.Bool("dry-run", false, "")
	if err := fset.Parse(args); err != nil || fset.NArg() != 0 {
		return syncUsage
	}
	// Drop privileges to the gh-sks service account when invoked as root so
	// manual syncs never traverse or modify the service-owned state directory
	// with root privileges.
	if os.Geteuid() == 0 {
		if u, err := user.Lookup(setup.ServiceUser); err == nil {
			uid, uErr := strconv.ParseUint(u.Uid, 10, 32)
			gid, gErr := strconv.ParseUint(u.Gid, 10, 32)
			if uErr == nil && gErr == nil {
				self, err := selfPath()
				if err != nil {
					return err
				}
				cmd := exec.CommandContext(ctx, self, append([]string{"sync"}, args...)...)
				cmd.Stdout, cmd.Stderr = a.stdout, a.stderr
				cmd.SysProcAttr = &syscall.SysProcAttr{
					Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)},
				}
				return cmd.Run()
			}
		}
	}
	client := github.New("gh-sks/" + version)
	return keysync.Run(ctx, keysync.Options{
		ConfigPath:    a.paths.ConfigFile,
		Cache:         a.cache(),
		LockPath:      a.paths.LockFile,
		CacheLockPath: a.paths.CacheLock,
		HistoryPath:   a.paths.HistoryFile,
		DryRun:        *dryRun,
		StatePath:     a.paths.StateFile,
		Fetcher:       client,
		IDChecker:     client,
		IDStatePath:   a.idStatePath(),
		Logger:        a.log,
		Out:           a.stdout,
	})
}

// keys is invoked by sshd for every public-key login attempt. It only reads
// the local cache so logins never depend on GitHub being reachable, and it
// drops keys whose grant has expired so expiry does not wait for a sync.
// Keys from source-restricted grants carry a from="..." option that sshd
// enforces.
func (a *app) keys(args []string) error {
	if len(args) != 1 {
		return usageError("usage: gh-sks keys <linux_user>")
	}
	data, err := a.cache().Read(args[0])
	if err != nil {
		return err
	}
	_, err = a.stdout.Write(keycache.Active(data, a.now()))
	return err
}

// errUnhealthy makes 'gh-sks status' exit non-zero after printing problems,
// so it can be used from monitoring scripts.
var errUnhealthy = errors.New("problems found")

// status reports local health. It reads only local state so it works when
// GitHub is unreachable; checks that need root are reported as not checked.
func (a *app) status(ctx context.Context, args []string) error {
	if err := noArgs("status", args); err != nil {
		return err
	}
	r := status.Check(ctx, status.Options{Paths: a.paths, IsRoot: os.Geteuid() == 0})
	if err := r.Write(a.stdout); err != nil {
		return err
	}
	if !r.Healthy() {
		return errUnhealthy
	}
	return nil
}

func selfPath() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(exe)
}

func (a *app) install(ctx context.Context, args []string) error {
	if err := noArgs("install", args); err != nil {
		return err
	}
	if err := requireRoot("install"); err != nil {
		return err
	}
	self, err := selfPath()
	if err != nil {
		return err
	}
	in := setup.New(a.log)
	in.Paths = a.paths
	return in.Install(ctx, self)
}

func (a *app) update(ctx context.Context, args []string) error {
	if err := noArgs("update", args); err != nil {
		return err
	}
	if err := requireRoot("update"); err != nil {
		return err
	}
	target := a.paths.Binary
	u := selfupdate.New()
	a.log.Info("Downloading latest release", "url", u.BaseURL)
	newVersion, err := u.Update(ctx, target)
	if err != nil {
		return fmt.Errorf("update failed: %w", err)
	}
	a.log.Info("Updated binary", "from", version, "to", newVersion)

	// Let the new binary refresh units and sshd config it may have changed.
	cmd := exec.CommandContext(ctx, target, "install")
	cmd.Stdout, cmd.Stderr = a.stdout, a.stderr
	return cmd.Run()
}

func (a *app) uninstall(ctx context.Context, args []string) error {
	if err := noArgs("uninstall", args); err != nil {
		return err
	}
	if err := requireRoot("uninstall"); err != nil {
		return err
	}
	in := setup.New(a.log)
	in.Paths = a.paths
	if err := in.Uninstall(ctx); err != nil {
		return err
	}
	a.log.Info("Uninstall complete")
	return nil
}

// repinFix suggests the 'add --repin' command that pins m's pair to the
// account that holds the name now, keeping its expiration and source
// address restriction.
func repinFix(ms []config.Mapping, m config.Mapping) string {
	if cmd, ok := config.KeepGrantCommand(ms, m, m.GitHubUser, true); ok {
		return cmd
	}
	return config.MixedFromFix(m)
}
