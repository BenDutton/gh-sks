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
	"github.com/BenDutton/gh-sks/internal/colour"
	"github.com/BenDutton/gh-sks/internal/config"
	"github.com/BenDutton/gh-sks/internal/github"
	"github.com/BenDutton/gh-sks/internal/keycache"
	"github.com/BenDutton/gh-sks/internal/keysync"
	"github.com/BenDutton/gh-sks/internal/selfupdate"
	"github.com/BenDutton/gh-sks/internal/setup"
	"github.com/BenDutton/gh-sks/internal/status"
	"github.com/BenDutton/gh-sks/internal/syncstate"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const usage = `Usage: gh-sks <command> [arguments]

Let GitHub users log in over SSH using the public keys on their GitHub account.

Commands:
  add <linux_user> <github_user> [--expires <time>] [--from <addresses>] [--max-stale <duration>]
                                      Allow a GitHub user to log in as a Linux user,
                                      optionally until an RFC 3339 time such as
                                      2025-06-30T17:00:00Z, only from IPv4/IPv6
                                      addresses or CIDR ranges such as
                                      10.8.0.0/16,203.0.113.7, and with its own limit
                                      on how long keys are served without a
                                      successful sync (e.g. 24h, 7d or off)
  remove <linux_user> <github_user>   Remove a mapping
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
	out    colour.Palette // for stdout
	errc   colour.Palette // for stderr
	log    *slog.Logger
	clock  func() time.Time // defaults to time.Now
	// journal runs journalctl; nil runs the real command.
	journal attribution.RunFunc

	// Used by check; nil means os.Stdin and os/user.
	stdin       io.Reader
	lookupUser  func(string) (*user.User, error)
	lookupGroup func(string) (*user.Group, error)
	groupIDs    func(*user.User) ([]string, error)
}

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
		out:    colour.For(stdout),
		errc:   colour.For(stderr),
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
		fmt.Fprintf(a.stderr, "%s %v\n", a.errPrefix(), err)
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

// errPrefix is the "gh-sks:" that starts messages on stderr.
func (a *app) errPrefix() string { return a.errc.Red("gh-sks:") }

// exitStatus ends the command with that status. The command has already
// reported whatever it needed to.
type exitStatus int

func (e exitStatus) Error() string { return fmt.Sprintf("exit status %d", int(e)) }

func requireRoot(cmd string) error {
	if os.Geteuid() != 0 {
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

const addUsage = usageError("usage: gh-sks add <linux_user> <github_user> [--expires <RFC 3339 time>] [--from <addresses>] [--max-stale <duration|off>]")

// addFlags are the options add accepts.
var addFlags = []string{"expires", "from", "max-stale"}

// addArgs parses add's arguments. Flags may appear before or after the
// positional arguments, as "--flag X" or "--flag=X".
func (a *app) addArgs(args []string) (config.Mapping, error) {
	var pos []string
	flags := map[string]string{}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		name, val, hasVal := strings.Cut(arg, "=")
		name = strings.TrimPrefix(strings.TrimPrefix(name, "-"), "-")
		if !strings.HasPrefix(arg, "-") || !slices.Contains(addFlags, name) {
			if strings.HasPrefix(arg, "-") {
				return config.Mapping{}, addUsage
			}
			pos = append(pos, arg)
			continue
		}
		if _, dup := flags[name]; dup {
			return config.Mapping{}, addUsage
		}
		if !hasVal {
			if i+1 >= len(args) {
				return config.Mapping{}, addUsage
			}
			i++
			val = args[i]
		}
		flags[name] = val
	}
	if len(pos) != 2 {
		return config.Mapping{}, addUsage
	}
	m, err := config.NewMapping(pos[0], pos[1])
	if err != nil {
		return config.Mapping{}, usageError(err.Error())
	}
	if from, ok := flags["from"]; ok {
		if m.From, err = config.ParseFrom(from); err != nil {
			return config.Mapping{}, usageError(err.Error())
		}
	}
	if v, ok := flags["max-stale"]; ok {
		if m.MaxStale, err = config.ParseMaxStale(v); err != nil {
			return config.Mapping{}, usageError(err.Error())
		}
	}
	if expires, ok := flags["expires"]; ok {
		if m.Expires, err = config.ParseExpiry(expires); err != nil {
			return config.Mapping{}, usageError(err.Error())
		}
		if m.Expired(a.now()) {
			return config.Mapping{}, usageError(fmt.Sprintf("expiration %s is not in the future", config.FormatExpiry(m.Expires)))
		}
	}
	return m, nil
}

// editOptions configures a config edit that holds the cache lock, so it
// cannot interleave with a sync's commit.
func (a *app) editOptions() keysync.RemoveOptions {
	opts := keysync.RemoveOptions{
		ConfigPath:    a.paths.ConfigFile,
		Cache:         a.cache(),
		CacheLockPath: a.paths.CacheLock,
		HistoryPath:   a.paths.HistoryFile,
		SettingsPath:  a.paths.SettingsFile,
		Logger:        a.log,
	}
	// The cache tree is writable by the service account, so never touch it
	// with root credentials: a compromised service account could plant
	// links there pointing at root-only files.
	if opts.Cache.UID >= 0 && opts.Cache.GID >= 0 {
		uid, gid := opts.Cache.UID, opts.Cache.GID
		opts.AsCacheOwner = func(fn func() error) error { return asUser(uid, gid, fn) }
	}
	return opts
}

func (a *app) add(ctx context.Context, args []string) error {
	m, err := a.addArgs(args)
	if err != nil {
		return err
	}
	if err := requireRoot("add"); err != nil {
		return err
	}
	if _, err := user.Lookup(m.LinuxUser); err != nil {
		a.log.Warn("Linux user does not exist on this system", "linux_user", m.LinuxUser)
	}
	ctx, cancel := context.WithTimeout(ctx, removeLockTimeout)
	defer cancel()
	res, err := keysync.Add(ctx, a.editOptions(), m)
	if err != nil {
		return err
	}
	attrs := []any{"linux_user", m.LinuxUser, "github_user", m.GitHubUser, "expires", expiresText(m.Expires), "from", fromText(m.From)}
	if m.MaxStale.Set() {
		attrs = append(attrs, "max_stale", m.MaxStale.String())
	}
	if m.MaxStale.Enabled() && m.MaxStale.Duration() < time.Hour {
		a.log.Warn("max_stale is under an hour; a few missed syncs will lock this user out", "max_stale", m.MaxStale.String())
	}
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
	removed, err := keysync.Remove(ctx, a.editOptions(), m)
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
	pairs := cfg.Pairs()
	settings, _, err := config.LoadSettings(a.paths.SettingsFile)
	if err != nil {
		// The service account may still read it (root:gh-sks 0640), so
		// logins may apply another limit than shown here.
		fmt.Fprintf(a.stderr, "%s cannot read %s, so MAX STALE shows the built-in default; run with sudo to see the configured limit: %v\n", a.errPrefix(), a.paths.SettingsFile, err)
		settings = config.Settings{}
	}
	cache := keycache.Cache{Dir: a.paths.CacheDir, UID: -1, GID: -1}
	synced := map[string]map[string]time.Time{} // linux user -> github user -> oldest sync
	// The sync state records each GitHub user's last successful fetch even
	// when nothing is cached for it (no keys on GitHub, or the keys were
	// removed), so LAST SYNC is shown then too. It is optional.
	var state *syncstate.State
	if a.paths.StateFile != "" {
		state, _ = syncstate.Load(a.paths.StateFile)
	}
	tw := tabwriter.NewWriter(a.stdout, 0, 0, 2, ' ', 0)
	now := a.now()
	c := a.out
	fmt.Fprintln(tw, header(c, "LINUX USER", "GITHUB USER", "EXPIRES", "FROM", "MAX STALE", "LAST SYNC"))
	for _, m := range cfg.Mappings {
		exp := c.Paint(colour.None, expiresText(m.Expires))
		if m.Expired(now) {
			exp = c.Red(expiresText(m.Expires) + " (expired)")
		}
		limit := pairs.MaxStaleFor(m.LinuxUser, m.GitHubUser, settings, now)
		limitText := limit.String()
		if !m.MaxStale.Set() {
			limitText += " (default)"
		}
		if _, ok := synced[m.LinuxUser]; !ok && a.paths.CacheDir != "" {
			synced[m.LinuxUser] = cachedSyncTimes(cache, m.LinuxUser)
		}
		last, known := synced[m.LinuxUser][m.GitHubUser]
		lastText := c.Dim("-")
		switch {
		case known && last.IsZero():
			lastText = c.Yellow("unknown (cached by an older version)")
		case known && limit.Stale(last, now):
			lastText = c.Red(config.FormatExpiry(last) + " (stale, not served)")
		case known && limit.Enabled():
			lastText = config.FormatExpiry(last) + " (max_stale cutoff " + config.FormatExpiry(last.Add(limit.Duration())) + ")"
		case known:
			lastText = config.FormatExpiry(last)
		case state != nil && state.Users[m.GitHubUser] != nil && state.Users[m.GitHubUser].LastSuccess != nil:
			lastText = c.Yellow(config.FormatExpiry(*state.Users[m.GitHubUser].LastSuccess) + " (no keys cached)")
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
			c.Paint(colour.None, m.LinuxUser), c.Paint(colour.None, m.GitHubUser), exp,
			c.Paint(colour.None, fromText(m.From)), c.Paint(colour.None, limitText), lastText)
	}
	return tw.Flush()
}

// cachedSyncTimes returns, for each GitHub user with keys cached for
// linuxUser, the oldest time those keys were synced. A zero time means the
// keys predate sync tracking. Unreadable caches yield no entries.
func cachedSyncTimes(c keycache.Cache, linuxUser string) map[string]time.Time {
	data, err := c.Read(linuxUser)
	if err != nil {
		return map[string]time.Time{}
	}
	return keycache.SyncTimes(data)
}

// header joins table column titles with tabs, in bold.
func header(c colour.Palette, cols ...string) string {
	for i, col := range cols {
		cols[i] = c.Bold(col)
	}
	return strings.Join(cols, "\t")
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
				fmt.Fprintf(a.stderr, "%s %v\n", a.errPrefix(), err)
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
			fmt.Fprintf(a.stderr, "%s reading %s: %v\n", a.errPrefix(), name, err)
		}
		return exitStatus(2)
	}
	if !quiet {
		for _, p := range res.Problems {
			fmt.Fprintln(a.stdout, p.FormatColour(name, a.out))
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
	return keysync.Run(ctx, keysync.Options{
		ConfigPath:    a.paths.ConfigFile,
		SettingsPath:  a.paths.SettingsFile,
		Cache:         a.cache(),
		LockPath:      a.paths.LockFile,
		CacheLockPath: a.paths.CacheLock,
		HistoryPath:   a.paths.HistoryFile,
		DryRun:        *dryRun,
		StatePath:     a.paths.StateFile,
		Fetcher:       github.New("gh-sks/" + version),
		Logger:        a.log,
		Out:           a.stdout,
	})
}

// keys is invoked by sshd for every public-key login attempt. It only reads
// the local cache so logins never depend on GitHub being reachable, and it
// drops keys whose grant has expired, or which have not synced within their
// max_stale, so neither limit waits for a sync. Keys from source-restricted
// grants carry a from="..." option that sshd enforces.
func (a *app) keys(args []string) error {
	if len(args) != 1 {
		return usageError("usage: gh-sks keys <linux_user>")
	}
	data, err := a.cache().Read(args[0])
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return nil
	}
	_, err = a.stdout.Write(keycache.Active(data, a.now(), a.loginPolicy(args[0])))
	return err
}

// loginPolicy decides, from the mapping file and global settings, which of
// linuxUser's cached keys may be served. When the mapping file is readable,
// keys whose pair it no longer grants are withheld, so removing or breaking
// a mapping can never serve keys under a looser fallback limit. Neither file
// is required: if the mapping file cannot be read, keys are judged by the
// global max_stale alone, and if the settings cannot be read, by the
// built-in default, so a broken config never disables the check.
func (a *app) loginPolicy(linuxUser string) keycache.Policy {
	return a.policies().login(linuxUser)
}

// policySnapshot is one read of the mapping file and settings, for commands
// that judge keys of several users, or judge them in more than one way, and
// must do so consistently.
type policySnapshot struct {
	readable bool
	pairs    config.Pairs
	settings config.Settings
	now      time.Time
}

func (a *app) policies() policySnapshot {
	// A loader that fails part-way returns what it parsed so far; discard
	// it so a value before the failure (such as "off") is never honoured.
	cfg, err := config.Load(a.paths.ConfigFile)
	readable := err == nil
	if !readable {
		cfg = config.File{}
	}
	return policySnapshot{readable: readable, pairs: cfg.Pairs(), settings: loadSettings(a.paths.SettingsFile), now: a.now()}
}

// login is the policy 'gh-sks keys' applies to linuxUser's cached keys.
func (s policySnapshot) login(linuxUser string) keycache.Policy {
	if s.readable {
		return s.pairs.Policy(linuxUser, s.settings, s.now)
	}
	return func(string) (config.MaxStale, bool) {
		return s.settings.MaxStale.Or(config.DefaultMaxStale), true
	}
}

// history judges, by the same rules as login, whether and until when cached
// keys were served, for attributing logins.
func (s policySnapshot) history() attribution.Policies {
	if !s.readable {
		// Logins then apply only the global limit.
		limit := s.settings.MaxStale.Or(config.DefaultMaxStale)
		return func(_, _ string, synced, now time.Time) (bool, time.Time) {
			if limit.Stale(synced, now) {
				return false, synced.Add(limit.Duration())
			}
			return true, time.Time{}
		}
	}
	return func(linuxUser, githubUser string, synced, now time.Time) (bool, time.Time) {
		return s.pairs.ServedUntil(linuxUser, githubUser, synced, s.settings, now)
	}
}

// loadSettings reads the global settings, or returns the built-in defaults
// if the file cannot be read in full.
func loadSettings(path string) config.Settings {
	s, _, err := config.LoadSettings(path)
	if err != nil {
		return config.Settings{}
	}
	return s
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
	if err := r.WriteColour(a.stdout, a.out); err != nil {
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
