//go:build unix

// Package status reports sync freshness, cached key availability, timer
// health and the effective sshd integration for 'gh-sks status'. It only
// reads local state, so it stays useful when GitHub is unreachable.
package status

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"os/user"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/BenDutton/gh-sks/internal/check"
	"github.com/BenDutton/gh-sks/internal/colour"
	"github.com/BenDutton/gh-sks/internal/config"
	"github.com/BenDutton/gh-sks/internal/keycache"
	"github.com/BenDutton/gh-sks/internal/keysync"
	"github.com/BenDutton/gh-sks/internal/setup"
	"github.com/BenDutton/gh-sks/internal/syncstate"
)

// DefaultStaleAfter is how old a successful fetch may be before it is
// reported as stale. The timer runs every 15 minutes, so this allows for
// several missed or failed runs.
const DefaultStaleAfter = time.Hour

// Options configures a status check. Zero-valued function fields use the
// real system.
type Options struct {
	Paths      setup.Paths
	StaleAfter time.Duration
	IsRoot     bool
	SSHD       string
	Now        func() time.Time
	RunOutput  func(ctx context.Context, name string, args ...string) ([]byte, error)
	// LookupUser checks that a Linux user exists. It returns
	// user.UnknownUserError for a missing user; any other error means the
	// lookup could not be completed and is reported as unchecked.
	LookupUser func(name string) error
	// CheckBinary reports permission problems that would make sshd refuse
	// the AuthorizedKeysCommand.
	CheckBinary func(path string) []string
	// Uptime returns time elapsed on CLOCK_MONOTONIC, which systemd uses
	// for the timer's OnBootSec/OnUnitActiveSec deadlines.
	Uptime func() (time.Duration, error)
	// LockWait is how long to wait for a running sync to finish before
	// reading its state and caches. Defaults to DefaultLockWait.
	LockWait time.Duration
	// ServiceAccount returns the AuthorizedKeysCommandUser that sshd runs
	// 'gh-sks keys' as. Status usually runs as root, so file access is
	// checked against this account rather than taken from status's own reads.
	ServiceAccount func() (*Account, error)
}

// Account is a user's identity for permission checks.
type Account struct {
	Name string
	UID  int
	GIDs []int // primary and supplementary groups
}

// lookupServiceAccount resolves the gh-sks account and its groups through
// the system's account services (getent and id), as sshd does, so group
// memberships from LDAP or SSSD count even in release (non-cgo) builds.
func lookupServiceAccount(ctx context.Context) (*Account, error) {
	u, err := check.LookupUser(ctx, setup.ServiceUser)
	if err != nil {
		return nil, err
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return nil, fmt.Errorf("non-numeric uid %q", u.Uid)
	}
	a := &Account{Name: setup.ServiceUser, UID: uid}
	// Permission checks pick the owner, group or other bits by membership,
	// so a partial group list could make them pass or fail wrongly.
	ids, err := check.GroupIDs(ctx, u)
	if err != nil {
		return nil, fmt.Errorf("group memberships: %w", err)
	}
	for _, s := range append([]string{u.Gid}, ids...) {
		if g, err := strconv.Atoi(s); err == nil && !slices.Contains(a.GIDs, g) {
			a.GIDs = append(a.GIDs, g)
		}
	}
	return a, nil
}

// LookupTimeout bounds each account lookup (getent or id), which can stall
// on an unreachable directory service.
const LookupTimeout = 10 * time.Second

// DefaultLockWait bounds how long status waits for an in-progress sync.
const DefaultLockWait = 15 * time.Second

// Mapping is the status of one configured mapping.
type Mapping struct {
	config.Mapping
	Status      string
	Result      syncstate.Result // empty if never fetched
	LastSuccess *time.Time
	Error       string
	CachedKeys  int // keys logins accept now; -1 if the cache could not be read
	// MaxStale is the limit that applies to the mapping's cached keys.
	MaxStale config.MaxStale
	// Synced is when the cached keys were last fetched, by the cache, and
	// zero if none are cached or they predate sync tracking.
	Synced time.Time
}

// Report is the outcome of a status check.
type Report struct {
	Now               time.Time
	StateFile         string
	StateMissing      bool
	LastRun           *syncstate.Run
	LastSuccessfulRun *time.Time
	Mappings          []Mapping
	Timer             []string
	SSHD              []string
	// Problems need attention. Unchecked lists things that could not be
	// verified and why; they are not counted as problems.
	Problems  []string
	Unchecked []string
}

// Healthy reports whether no problems were found.
func (r *Report) Healthy() bool { return len(r.Problems) == 0 }

func (r *Report) problem(format string, args ...any) {
	r.Problems = append(r.Problems, fmt.Sprintf(format, args...))
}

func (r *Report) unchecked(format string, args ...any) {
	r.Unchecked = append(r.Unchecked, fmt.Sprintf(format, args...))
}

// Check gathers the status of the local installation.
func Check(ctx context.Context, opts Options) *Report {
	if opts.StaleAfter <= 0 {
		opts.StaleAfter = DefaultStaleAfter
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.SSHD == "" {
		opts.SSHD = setup.SSHDPath()
	}
	if opts.RunOutput == nil {
		opts.RunOutput = runOutput
	}
	if opts.LookupUser == nil {
		opts.LookupUser = func(name string) error {
			ctx, cancel := context.WithTimeout(ctx, LookupTimeout)
			defer cancel()
			_, err := check.LookupUser(ctx, name)
			return err
		}
	}
	if opts.Uptime == nil {
		opts.Uptime = monotonicNow
	}
	if opts.ServiceAccount == nil {
		opts.ServiceAccount = func() (*Account, error) {
			ctx, cancel := context.WithTimeout(ctx, LookupTimeout)
			defer cancel()
			return lookupServiceAccount(ctx)
		}
	}
	// Look the account up once, before taking the cache lock: a stalled
	// directory service must not hold up sync or 'gh-sks remove'.
	acct, acctErr := opts.ServiceAccount()
	opts.ServiceAccount = func() (*Account, error) { return acct, acctErr }
	if opts.CheckBinary == nil {
		opts.CheckBinary = func(path string) []string {
			issues := append(setup.CheckBinaryPermissions(path), executableIssues(path)...)
			if len(issues) > 0 {
				return issues
			}
			acct, err := opts.ServiceAccount()
			if err != nil {
				return nil // reported once by Check
			}
			return binaryAccessIssues(path, acct)
		}
	}

	if opts.LockWait <= 0 {
		opts.LockWait = DefaultLockWait
	}

	r := &Report{Now: opts.Now(), StateFile: opts.Paths.StateFile}
	var unknown user.UnknownUserError
	switch {
	case errors.As(acctErr, &unknown):
		r.problem("Service account %s not found, so sshd cannot run 'gh-sks keys'; run 'sudo gh-sks install'", setup.ServiceUser)
	case acctErr != nil:
		r.unchecked("Binary and cache access for %s: could not look up the account: %v", setup.ServiceUser, acctErr)
	}

	// Sync commits caches and saves its state file, and 'gh-sks remove'
	// edits the config and caches, while holding the cache lock exclusively.
	// Hold it shared while reading all three so they describe one point in
	// time. Writers wait for this lock, so a status run only delays them;
	// status never touches the sync lock, which sync takes non-blocking to
	// detect another sync.
	consistent := true
	release, err := keysync.ReadLock(ctx, opts.Paths.CacheLock, opts.LockWait)
	switch {
	case err == nil:
	case errors.Is(err, keysync.ErrLocked) || ctx.Err() != nil:
		consistent = false
		r.unchecked("A sync or removal was still running after %s; cached key counts were not compared with the last fetch, and cached grants missing from the config were not looked for", opts.LockWait)
	default:
		consistent = false
		r.problem("Cannot take the cache lock: %v", err)
	}
	// A sync may have finished while we waited; take the report time after
	// the wait so its timestamps are not shown as being in the future.
	r.Now = opts.Now()
	mappings, pol := r.checkConfig(opts)
	st := r.checkState(opts)
	r.checkMappings(opts, mappings, pol, st, consistent)
	r.checkUnconfiguredCache(opts, mappings, pol, consistent)
	r.checkCacheAccess(opts)
	r.checkPolicyAccess(opts)
	if release != nil {
		release()
	}
	// Account lookups can stall, so they run after the lock is released.
	r.checkLinuxUsers(opts, mappings)

	r.checkTimer(ctx, opts)
	r.checkSSHD(ctx, opts, mappings)
	return r
}

func runOutput(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return out, fmt.Errorf("%w: %s", err, msg)
		}
	}
	return out, err
}

// policy judges cached keys as 'gh-sks keys' does, from the same mapping
// file and settings.
type policy struct {
	readable bool
	pairs    config.Pairs
	settings config.Settings
	now      time.Time
}

// login is the policy 'gh-sks keys' applies to linuxUser's cached keys: if
// the mapping file is readable, pairs it no longer grants are withheld, and
// keys past their max_stale are withheld either way.
func (p policy) login(linuxUser string) keycache.Policy {
	if p.readable {
		return p.pairs.Policy(linuxUser, p.settings, p.now)
	}
	return func(string) (config.MaxStale, bool) {
		return p.settings.MaxStale.Or(config.DefaultMaxStale), true
	}
}

func (r *Report) checkConfig(opts Options) ([]config.Mapping, policy) {
	pol := policy{settings: r.checkSettings(opts), now: r.Now}
	cfg, err := config.Load(opts.Paths.ConfigFile)
	if errors.Is(err, fs.ErrNotExist) {
		r.problem("Config file not found: %s; run 'sudo gh-sks install'", opts.Paths.ConfigFile)
		return nil, pol
	}
	if err != nil {
		r.problem("Cannot read config %s: %v", opts.Paths.ConfigFile, err)
		return nil, pol
	}
	pol.readable, pol.pairs = true, cfg.Pairs()
	for _, line := range cfg.Malformed {
		r.problem("Malformed config line ignored: %q", line)
	}
	// Collapse repeated pairs the way sync does: a non-expiring line wins,
	// otherwise the latest expiration.
	var out []config.Mapping
	for _, m := range cfg.Mappings {
		// Grants with different from= values stay separate: each one
		// has its own cached keys.
		i := slices.IndexFunc(out, func(o config.Mapping) bool { return m.Equal(o) && m.From == o.From })
		switch {
		case i < 0:
			out = append(out, m)
		case out[i].Expires.IsZero():
		case m.Expires.IsZero() || m.Expires.After(out[i].Expires):
			out[i].Expires = m.Expires
		}
	}
	return out, pol
}

func (r *Report) checkState(opts Options) *syncstate.State {
	st, err := syncstate.Load(opts.Paths.StateFile)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		r.StateMissing = true
		r.problem("No sync has been recorded yet; run 'sudo gh-sks sync'")
		return nil
	case err != nil:
		r.problem("Cannot read sync state: %v", err)
		return nil
	}
	r.LastRun = st.LastRun
	r.LastSuccessfulRun = st.LastSuccessfulRun
	if st.LastRun == nil {
		r.problem("No sync has been recorded yet; run 'sudo gh-sks sync'")
		return st
	}
	if age := r.Now.Sub(st.LastRun.Finished); age > opts.StaleAfter {
		r.problem("Last sync ran %s; check that gh-sks.timer is running", ago(r.Now, st.LastRun.Finished))
	}
	if n := len(st.LastRun.Errors); n > 0 {
		r.problem("Last sync finished with %d error(s); see 'journalctl -u gh-sks'", n)
	}
	return st
}

// checkMappings compares each mapping's cache with its fetch history. When
// consistent is false a sync may be mid-way through updating the cache, so
// cached key counts are not compared with the last fetch.
// checkLinuxUsers checks that each mapped Linux user exists. Only an
// unknown user is a problem; a lookup that fails is reported as unchecked.
func (r *Report) checkLinuxUsers(opts Options, mappings []config.Mapping) {
	checked := map[string]bool{}
	for _, m := range mappings {
		if checked[m.LinuxUser] {
			continue
		}
		checked[m.LinuxUser] = true
		var unknown user.UnknownUserError
		switch err := opts.LookupUser(m.LinuxUser); {
		case errors.As(err, &unknown):
			r.problem("Linux user %s does not exist on this system", m.LinuxUser)
		case err != nil:
			r.unchecked("Could not look up Linux user %s: %v", m.LinuxUser, err)
		}
	}
}

// checkSettings reads the global settings as 'gh-sks keys' does: a file
// that cannot be read in full leaves the built-in defaults in force.
func (r *Report) checkSettings(opts Options) config.Settings {
	s, warnings, err := config.LoadSettings(opts.Paths.SettingsFile)
	if err != nil {
		r.problem("Cannot read settings %s, so the built-in max_stale (%s) applies: %v", opts.Paths.SettingsFile, config.DefaultMaxStale, err)
		return config.Settings{}
	}
	for _, w := range warnings {
		r.problem("Settings %s: %s", opts.Paths.SettingsFile, w)
	}
	return s
}

func (r *Report) checkMappings(opts Options, mappings []config.Mapping, pol policy, st *syncstate.State, consistent bool) {
	cache := keycache.Cache{Dir: opts.Paths.CacheDir, UID: -1, GID: -1}
	type cached struct {
		byGrant  map[grant]int          // keys that still authorize logins
		withheld map[grant]withheldKeys // live keys 'gh-sks keys' holds back
		synced   map[string]time.Time   // oldest sync time per GitHub user
		err      error
	}
	cachedFor := map[string]cached{}

	for _, m := range mappings {
		ms := Mapping{Mapping: m}
		label := m.LinuxUser + " <- " + m.GitHubUser
		if m.From != "" {
			// Repeated pairs with different from= values are separate
			// grants; say which one this is.
			label += " (from=" + m.From + ")"
		}

		c, ok := cachedFor[m.LinuxUser]
		if !ok {
			data, err := cache.Read(m.LinuxUser)
			login := pol.login(m.LinuxUser)
			c = cached{byGrant: activeKeysByGrant(data, r.Now, login), withheld: withheldKeysByGrant(data, r.Now, login), synced: keycache.SyncTimes(data), err: err}
			cachedFor[m.LinuxUser] = c
			if err != nil {
				r.problem("Cannot read cached keys for %s: %v", m.LinuxUser, err)
			}
		}
		if c.err != nil {
			ms.CachedKeys = -1
		} else {
			// Keys cached under another from= value do not count: they
			// carry a restriction the config no longer has, which
			// checkUnconfiguredCache reports.
			ms.CachedKeys = c.byGrant[grant{m.GitHubUser, m.From}]
		}
		ms.MaxStale = pol.pairs.MaxStaleFor(m.LinuxUser, m.GitHubUser, pol.settings, r.Now)
		synced, haveSynced := c.synced[m.GitHubUser]
		ms.Synced = synced

		var u *syncstate.User
		if st != nil {
			u = st.Users[m.GitHubUser]
		}

		// Expired grants are skipped by sync, and 'gh-sks keys' withholds
		// their keys once no unexpired line grants the pair, even when the
		// cache still tags them with an older, later expiration (or none).
		// If another line of the pair (with another from= value) is still
		// unexpired, the keys cached under this grant's restriction keep
		// authorizing logins until the next sync rewrites them. Any fetch
		// history recorded before the expiration (or for another, active
		// mapping of the same GitHub user) is still shown.
		if m.Expired(r.Now) {
			ms.Status = "expired"
			if u != nil {
				ms.LastSuccess = u.LastSuccess
			}
			if ms.CachedKeys > 0 {
				ms.Status = "expired (keys still active)"
				r.problem("%s: grant expired %s but %d cached key(s) still authorize logins; run 'sudo gh-sks sync' to apply the expiration", label, ago(r.Now, m.Expires), ms.CachedKeys)
			}
			r.Mappings = append(r.Mappings, ms)
			continue
		}

		// Keys that have not synced within max_stale stay cached, but
		// logins refuse them, whatever the fetch history says or whether
		// there is one: the cached sync times alone decide.
		pastMaxStale := haveSynced && ms.MaxStale.Stale(synced, r.Now)
		cacheAge := func() {
			if !haveSynced || synced.IsZero() || !ms.MaxStale.Enabled() {
				return
			}
			cutoff := synced.Add(ms.MaxStale.Duration())
			switch {
			case pastMaxStale:
				ms.Status += " (past max_stale, not served)"
				r.problem("%s: cached keys last synced %s are past max_stale %s and no longer authorize logins (cutoff %s); fix the sync or raise max_stale", label, ago(r.Now, synced), ms.MaxStale, stamp(r.Now, cutoff))
			case r.Now.Sub(synced) >= ms.MaxStale.Duration()/2:
				r.problem("%s: cached keys last synced %s stop authorizing logins at %s (max_stale %s) unless a sync succeeds", label, ago(r.Now, synced), stamp(r.Now, cutoff), ms.MaxStale)
			}
		}

		if u == nil {
			ms.Status = "not synced"
			if st != nil {
				r.problem("%s: not fetched yet; run 'sudo gh-sks sync'", label)
			}
			cacheAge()
			r.Mappings = append(r.Mappings, ms)
			continue
		}
		ms.Result = u.Result
		ms.LastSuccess = u.LastSuccess
		ms.Error = u.Error
		stale := u.LastSuccess == nil || r.Now.Sub(*u.LastSuccess) > opts.StaleAfter

		switch u.Result {
		case syncstate.ResultOK:
			ms.Status = "ok"
			// The last fetch wrote exactly the keys it got. Fewer usable
			// cached keys means some cannot authenticate (a failed cache
			// write, a hand-edited cache, or a mapping added since); more
			// means keys GitHub no longer lists, such as a removed key,
			// still authorize logins.
			switch {
			case !consistent, pastMaxStale:
				// Keys withheld for max_stale are reported below,
				// not as missing.
			case ms.CachedKeys < u.Keys && ms.CachedKeys+c.withheld[grant{m.GitHubUser, m.From}].total() >= u.Keys:
				ms.Status = "withheld keys"
				r.reportWithheld(label, m.LinuxUser, c.withheld[grant{m.GitHubUser, m.From}])
			case ms.CachedKeys == 0:
				ms.Status = "missing keys"
				r.problem("%s: %d key(s) on GitHub but none cached; run 'sudo gh-sks sync'", label, u.Keys)
			case ms.CachedKeys > 0 && ms.CachedKeys < u.Keys:
				ms.Status = "missing keys"
				r.problem("%s: only %d of %d key(s) from GitHub are cached; run 'sudo gh-sks sync'", label, ms.CachedKeys, u.Keys)
			case ms.CachedKeys > u.Keys:
				ms.Status = "extra keys"
				r.problem("%s: %d key(s) cached but GitHub listed only %d; the extra key(s) still authorize logins, run 'sudo gh-sks sync' to remove them", label, ms.CachedKeys, u.Keys)
			}
		case syncstate.ResultNoKeys:
			ms.Status = "no keys"
			r.problem("%s: GitHub user has no public SSH keys", label)
			r.leftoverKeys(label, ms.CachedKeys, consistent)
		case syncstate.ResultNotFound:
			ms.Status = "not found"
			r.problem("%s: GitHub user not found", label)
			r.leftoverKeys(label, ms.CachedKeys, consistent)
		default:
			ms.Status = "failed"
			last := "never fetched successfully"
			if u.LastSuccess != nil {
				last = "last successful fetch " + ago(r.Now, *u.LastSuccess)
			}
			r.problem("%s: last fetch failed (%s); %d cached key(s) still in use, %s", label, u.Error, max(ms.CachedKeys, 0), last)
		}
		cacheAge()
		if u.Result != syncstate.ResultOK {
			r.reportWithheld(label, m.LinuxUser, c.withheld[grant{m.GitHubUser, m.From}])
		}
		if stale && u.Result != syncstate.ResultNotFound {
			ms.Status += " (stale)"
			if u.Result == syncstate.ResultOK || u.Result == syncstate.ResultNoKeys {
				if u.LastSuccess == nil {
					r.problem("%s: sync state has no successful fetch time; run 'sudo gh-sks sync'", label)
				} else {
					r.problem("%s: keys last fetched %s", label, ago(r.Now, *u.LastSuccess))
				}
			}
		}
		r.Mappings = append(r.Mappings, ms)
	}
}

func (r *Report) checkTimer(ctx context.Context, opts Options) {
	props, err := systemdShow(ctx, opts, "gh-sks.timer", "LoadState", "UnitFileState", "ActiveState", "LastTriggerUSec", "NextElapseUSecRealtime", "NextElapseUSecMonotonic")
	if err != nil {
		r.unchecked("Timer: cannot query systemd: %v", err)
		return
	}
	if props["LoadState"] != "loaded" {
		r.Timer = append(r.Timer, "gh-sks.timer: not installed")
		r.problem("gh-sks.timer is not installed (%s); run 'sudo gh-sks install'", props["LoadState"])
		return
	}
	r.Timer = append(r.Timer, fmt.Sprintf("gh-sks.timer: %s, %s", props["UnitFileState"], props["ActiveState"]))
	if props["UnitFileState"] != "enabled" {
		r.problem("gh-sks.timer is %s, not enabled; run 'sudo systemctl enable --now gh-sks.timer'", props["UnitFileState"])
	}
	if props["ActiveState"] != "active" {
		r.problem("gh-sks.timer is %s, not active; run 'sudo systemctl start gh-sks.timer'", props["ActiveState"])
	}
	if v := props["LastTriggerUSec"]; v != "" && v != "n/a" {
		r.Timer = append(r.Timer, "Last triggered: "+v)
	}
	if next := nextRun(props, opts.Now, opts.Uptime); next != "" {
		r.Timer = append(r.Timer, "Next run: "+next)
	}

	svc, err := systemdShow(ctx, opts, "gh-sks.service", "Result")
	if err != nil {
		r.unchecked("Sync service: cannot query systemd: %v", err)
		return
	}
	if res := svc["Result"]; res != "" {
		r.Timer = append(r.Timer, "Last service result: "+res)
		if res != "success" {
			r.problem("Last gh-sks.service run did not succeed (%s); see 'journalctl -u gh-sks'", res)
		}
	}
}

func systemdShow(ctx context.Context, opts Options, unit string, props ...string) (map[string]string, error) {
	out, err := opts.RunOutput(ctx, "systemctl", "show", unit, "--property="+strings.Join(props, ","))
	if err != nil {
		return nil, err
	}
	m := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		if k, v, ok := strings.Cut(sc.Text(), "="); ok {
			m[k] = strings.TrimSpace(v)
		}
	}
	return m, nil
}

func (r *Report) checkSSHD(ctx context.Context, opts Options, mappings []config.Mapping) {
	p := opts.Paths
	want := setup.SSHDDropIn(p.Binary)
	switch have, err := os.ReadFile(p.SSHDDropIn); {
	case errors.Is(err, fs.ErrNotExist):
		r.problem("sshd drop-in %s is missing; run 'sudo gh-sks install'", p.SSHDDropIn)
	case err != nil:
		r.unchecked("sshd drop-in %s: %v", p.SSHDDropIn, err)
	case string(have) != want:
		r.problem("sshd drop-in %s has been modified; run 'sudo gh-sks install' to restore it", p.SSHDDropIn)
	default:
		r.SSHD = append(r.SSHD, "Drop-in: "+p.SSHDDropIn)
	}

	if f, err := os.Open(p.SSHDConfig); err == nil {
		for _, issue := range setup.SSHDConfigIssues(f) {
			r.problem("%s: %s", p.SSHDConfig, issue)
		}
		f.Close()
	} else if !errors.Is(err, fs.ErrNotExist) {
		r.unchecked("%s: %v", p.SSHDConfig, err)
	}

	for _, issue := range opts.CheckBinary(p.Binary) {
		r.problem("%s", issue)
	}

	if !opts.IsRoot {
		r.unchecked("Effective sshd configuration: 'sshd -T' requires root; run 'sudo gh-sks status'")
		return
	}
	var users []string
	for _, m := range mappings {
		users = append(users, m.LinuxUser)
	}
	slices.Sort(users)
	users = slices.Compact(users)
	if len(users) == 0 {
		users = []string{"root"}
	}
	var ok []string
	for _, u := range users {
		out, err := opts.RunOutput(ctx, opts.SSHD, "-T", "-C", fmt.Sprintf("user=%s,host=localhost,addr=127.0.0.1", u))
		if err != nil {
			r.problem("Cannot evaluate effective sshd config for %s: %v", u, err)
			continue
		}
		issues := append(setup.EffectiveSSHDIssues(out, p.Binary), pubkeyAuthIssues(out)...)
		for _, issue := range issues {
			r.problem("sshd for %s: %s", u, issue)
		}
		if len(issues) == 0 {
			ok = append(ok, u)
		}
	}
	if len(ok) > 0 {
		r.SSHD = append(r.SSHD, "Effective config uses gh-sks for: "+strings.Join(ok, ", "))
	}
}

// pubkeyAuthIssues reports effective sshd settings (from 'sshd -T') under
// which the keys gh-sks serves are never used: public-key authentication
// turned off, or AuthenticationMethods lists that all leave it out.
func pubkeyAuthIssues(sshdT []byte) []string {
	var issues []string
	for _, line := range strings.Split(string(sshdT), "\n") {
		key, val, _ := strings.Cut(strings.TrimSpace(line), " ")
		val = strings.TrimSpace(val)
		switch strings.ToLower(key) {
		case "pubkeyauthentication":
			if strings.EqualFold(val, "no") {
				issues = append(issues, "PubkeyAuthentication is no, so the keys gh-sks serves are never used")
			}
		case "authenticationmethods":
			if val == "" || strings.EqualFold(val, "any") {
				continue
			}
			usesKeys := false
			for _, list := range strings.Fields(val) {
				for _, method := range strings.Split(list, ",") {
					m, _, _ := strings.Cut(method, ":")
					usesKeys = usesKeys || strings.EqualFold(m, "publickey")
				}
			}
			if !usesKeys {
				issues = append(issues, fmt.Sprintf("AuthenticationMethods %q does not include publickey, so the keys gh-sks serves are never used", val))
			}
		}
	}
	return issues
}

// Write prints the report for humans.
func (r *Report) Write(w io.Writer) error {
	return r.WriteColour(w, colour.Off)
}

// WriteColour is Write with headings and health highlighted by c.
func (r *Report) WriteColour(w io.Writer, c colour.Palette) error {
	bw := bufio.NewWriter(w)

	fmt.Fprintln(bw, c.Bold("Sync"))
	switch {
	case r.StateMissing:
		fmt.Fprintf(bw, "  Last sync:             never (no state in %s)\n", r.StateFile)
	case r.LastRun == nil:
		fmt.Fprintln(bw, "  Last sync:             unknown")
	default:
		line := "  Last sync:             " + stamp(r.Now, r.LastRun.Finished)
		if n := len(r.LastRun.Errors); n > 0 {
			line += c.Red(fmt.Sprintf(", %d error(s)", n))
		}
		fmt.Fprintln(bw, line)
		for _, e := range r.LastRun.Errors {
			fmt.Fprintf(bw, "    %s\n", c.Red(e))
		}
	}
	if !r.StateMissing && r.LastRun != nil {
		last := "never"
		if r.LastSuccessfulRun != nil {
			last = stamp(r.Now, *r.LastSuccessfulRun)
		}
		fmt.Fprintf(bw, "  Last error-free sync:  %s\n", last)
	}

	fmt.Fprintln(bw, "\n"+c.Bold("Mappings"))
	if len(r.Mappings) == 0 {
		fmt.Fprintln(bw, "  No mappings configured.")
	} else {
		tw := tabwriter.NewWriter(bw, 0, 0, 2, ' ', 0)
		// Every cell but the last column's is styled, so escape codes add
		// the same width to each and the columns stay aligned.
		hdr := []string{"LINUX USER", "GITHUB USER", "FROM", "STATUS", "CACHED KEYS", "MAX STALE", "LAST SUCCESSFUL FETCH"}
		for i, h := range hdr {
			hdr[i] = c.Bold(h)
		}
		fmt.Fprintln(tw, "  "+strings.Join(hdr, "\t"))
		cell := func(s string) string { return c.Paint(colour.None, s) }
		for _, m := range r.Mappings {
			keys := fmt.Sprint(m.CachedKeys)
			if m.CachedKeys < 0 {
				keys = "?"
			}
			last := "never"
			if m.LastSuccess != nil {
				last = stamp(r.Now, *m.LastSuccess)
			} else if r.StateMissing {
				last = "unknown"
			}
			from := m.From
			if from == "" {
				from = "any"
			}
			limit := "-"
			if m.MaxStale.Set() {
				limit = m.MaxStale.String()
			}
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%s\t%s\n",
				cell(m.LinuxUser), cell(m.GitHubUser), cell(from), c.Paint(mappingStyle(m.Status), m.Status), cell(keys), cell(limit), last)
		}
		tw.Flush()
	}

	section := func(title string, lines []string) {
		fmt.Fprintf(bw, "\n%s\n", c.Bold(title))
		if len(lines) == 0 {
			fmt.Fprintln(bw, "  (no information)")
		}
		for _, l := range lines {
			fmt.Fprintf(bw, "  %s\n", l)
		}
	}
	section("Timer", r.Timer)
	section("SSH", r.SSHD)

	if len(r.Unchecked) > 0 {
		fmt.Fprintln(bw, "\n"+c.Bold("Not checked"))
		for _, u := range r.Unchecked {
			fmt.Fprintf(bw, "  - %s\n", c.Dim(u))
		}
	}
	if r.Healthy() {
		fmt.Fprintln(bw, "\n"+c.Green("No problems found."))
	} else {
		fmt.Fprintln(bw, "\n"+c.Bold(c.Red(fmt.Sprintf("Problems (%d)", len(r.Problems)))))
		for _, p := range r.Problems {
			fmt.Fprintf(bw, "  %s %s\n", c.Red("-"), p)
		}
	}
	return bw.Flush()
}

// mappingStyle colours a mapping's Status: green when its keys are served
// as expected, red when they are not served or should not be, dim for an
// expired mapping, and yellow for anything else worth a look.
func mappingStyle(status string) colour.Style {
	switch {
	case status == "ok":
		return colour.Green
	case strings.Contains(status, "not served"), strings.HasPrefix(status, "failed"),
		strings.HasPrefix(status, "not found"), strings.HasPrefix(status, "expired (keys still active)"):
		return colour.Red
	case strings.HasPrefix(status, "expired"):
		return colour.Dim
	default:
		return colour.Yellow
	}
}

func stamp(now, t time.Time) string {
	return t.Local().Format("2006-01-02 15:04:05 MST") + " (" + ago(now, t) + ")"
}

func ago(now, t time.Time) string {
	d := now.Sub(t)
	switch {
	case d < 0:
		return "in the future; check the system clock"
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d/time.Minute))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh%dm ago", int(d/time.Hour), int(d%time.Hour/time.Minute))
	default:
		return fmt.Sprintf("%dd ago", int(d/(24*time.Hour)))
	}
}

// executableIssues reports an installed binary that sshd could not run.
// CheckBinaryPermissions covers ownership and write bits but not this.
func executableIssues(path string) []string {
	fi, err := os.Stat(path)
	if err != nil {
		return nil // reported by CheckBinaryPermissions
	}
	if !fi.Mode().IsRegular() {
		return []string{fmt.Sprintf("%s is not a regular file; run 'sudo gh-sks install'", path)}
	}
	if fi.Mode().Perm()&0o111 == 0 {
		return []string{fmt.Sprintf("%s is not executable (mode %04o), so sshd cannot run it; run 'sudo chmod 0755 %s'", path, fi.Mode().Perm(), path)}
	}
	return nil
}

// nextRun returns when the timer fires next. The installed timer only uses
// monotonic deadlines (OnBootSec, OnUnitActiveSec), which systemd reports as
// time since boot, so those are converted to wall-clock time.
// nextRun reads the wall clock (now) right after the monotonic one, so time
// spent earlier in the report, such as slow account lookups, cannot skew
// the conversion of a monotonic deadline.
func nextRun(props map[string]string, clock func() time.Time, uptime func() (time.Duration, error)) string {
	if v := props["NextElapseUSecRealtime"]; v != "" && v != "n/a" && v != "0" {
		return v
	}
	deadline, ok := parseTimespan(props["NextElapseUSecMonotonic"])
	if !ok || deadline == 0 {
		return ""
	}
	up, err := uptime()
	if err != nil {
		return ""
	}
	now := clock()
	at := now.Add(deadline - up)
	if at.Before(now) {
		return "due now"
	}
	return at.Local().Format("2006-01-02 15:04:05 MST") + " (in " + until(now, at) + ")"
}

var timespanUnits = map[string]time.Duration{
	"us": time.Microsecond, "ms": time.Millisecond, "s": time.Second,
	"min": time.Minute, "h": time.Hour, "d": 24 * time.Hour,
	"w": 7 * 24 * time.Hour, "month": 2629800 * time.Second, "y": 31557600 * time.Second,
}

// parseTimespan parses systemd's timespan format, e.g. "1h 2min 3.5s".
func parseTimespan(s string) (time.Duration, bool) {
	s = strings.TrimSpace(s)
	if s == "" || s == "n/a" || s == "infinity" {
		return 0, false
	}
	if s == "0" {
		return 0, true
	}
	var total time.Duration
	for _, tok := range strings.Fields(s) {
		i := strings.IndexFunc(tok, func(r rune) bool { return (r < '0' || r > '9') && r != '.' })
		if i <= 0 {
			return 0, false
		}
		n, err := strconv.ParseFloat(tok[:i], 64)
		unit, ok := timespanUnits[tok[i:]]
		if err != nil || !ok {
			return 0, false
		}
		total += time.Duration(n * float64(unit))
	}
	return total, true
}

func until(now, t time.Time) string {
	d := t.Sub(now)
	switch {
	case d < time.Minute:
		return "under a minute"
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d/time.Minute))
	default:
		return fmt.Sprintf("%dh%dm", int(d/time.Hour), int(d%time.Hour/time.Minute))
	}
}

// grant identifies the cached keys of one mapping: the GitHub user and its
// canonical from= value ("" if unrestricted).
type grant struct{ gh, from string }

// activeKeysByGrant counts cached keys per grant that 'gh-sks keys' still
// serves under policy, ignoring keys whose grant has expired, whose mapping
// is gone, or which are past their max_stale.
func activeKeysByGrant(data []byte, now time.Time, policy keycache.Policy) map[grant]int {
	counts := map[grant]int{}
	for _, line := range strings.Split(string(keycache.Active(data, now, policy)), "\n") {
		if ignoredBySSHD(line) || !validKey(line) {
			continue
		}
		if e, ok, err := keycache.ParseLine(line); ok && err == nil {
			counts[grant{e.GitHubUser, e.From}]++
		}
	}
	return counts
}

// withheldKeys counts the distinct unexpired keys of a grant that
// 'gh-sks keys' holds back, by reason.
type withheldKeys struct {
	conflict int // granted to the Linux user under another from= restriction too
	damaged  int // held back only because the cache file is damaged
}

func (w withheldKeys) total() int { return w.conflict + w.damaged }

// reportWithheld reports a mapping's withheld keys, if any, with what fixes
// each kind: a conflict needs a config change, damage a sync.
func (r *Report) reportWithheld(label, linuxUser string, w withheldKeys) {
	if w.conflict > 0 {
		r.problem("%s: %d key(s) withheld because %s is also granted the same key under a different from= restriction; give every mapping that shares the key the same from= value", label, w.conflict, linuxUser)
	}
	if w.damaged > 0 {
		r.problem("%s: %d key(s) withheld because the cached keys for %s are damaged; run 'sudo gh-sks sync' to rewrite them", label, w.damaged, linuxUser)
	}
}

// withheldKeysByGrant counts, per grant, the distinct unexpired keys that
// sync withheld and that 'gh-sks keys' does not serve now under policy.
// Keys policy refuses (past max_stale, or no longer granted) are not
// counted: they are not served whatever their restrictions.
func withheldKeysByGrant(data []byte, now time.Time, policy keycache.Policy) map[grant]withheldKeys {
	served := map[string]bool{}
	for _, line := range strings.Split(string(keycache.Active(data, now, policy)), "\n") {
		served[line] = true
	}
	accept := policy.Accepts(now)
	conflicting := keycache.Conflicting(data, now, accept)
	type withheldKey struct {
		g  grant
		id string
	}
	seen := map[withheldKey]bool{}
	counts := map[grant]withheldKeys{}
	for _, line := range strings.Split(string(data), "\n") {
		e, ok, err := keycache.ParseLine(line)
		if !ok || err != nil || !e.Withheld || (!e.Expires.IsZero() && !now.Before(e.Expires)) || (accept != nil && !accept(e)) {
			continue
		}
		e.Withheld = false
		k := withheldKey{grant{e.GitHubUser, e.From}, keycache.KeyID(e.Key)}
		if served[e.String()] || seen[k] {
			continue
		}
		seen[k] = true
		w := counts[k.g]
		if conflicting[k.id] {
			w.conflict++
		} else {
			w.damaged++
		}
		counts[k.g] = w
	}
	return counts
}

// fromText describes a cached from= value for a problem message.
func fromText(from string) string {
	if from == "" {
		return "from any address"
	}
	return "only from " + from
}

// ignoredBySSHD reports whether sshd skips line when reading the keys
// 'gh-sks keys' prints: blank lines and comments. A commented-out key does
// not authorize logins, and a comment is not a stray key.
func ignoredBySSHD(line string) bool {
	line = strings.TrimSpace(line)
	return line == "" || strings.HasPrefix(line, "#")
}

// checkUnconfiguredCache reports cached keys that still authorize logins but
// belong to no configured mapping. 'gh-sks keys' withholds keys whose
// mapping is gone while it can read the config, so these are keys it serves
// because the config is unreadable, and keys gh-sks did not add.
func (r *Report) checkUnconfiguredCache(opts Options, mappings []config.Mapping, pol policy, consistent bool) {
	if !consistent {
		return
	}
	cache := keycache.Cache{Dir: opts.Paths.CacheDir, UID: -1, GID: -1}
	users, err := cache.Users()
	if err != nil {
		r.problem("Cannot list cached keys in %s: %v", opts.Paths.CacheDir, err)
		return
	}
	configured := map[string]bool{}
	mapped := map[string]bool{}
	for _, m := range mappings {
		configured[m.LinuxUser+"\x00"+m.GitHubUser] = true
		configured[m.LinuxUser+"\x00"+m.GitHubUser+"\x00"+m.From] = true
		mapped[m.LinuxUser] = true
	}
	for _, linuxUser := range users {
		data, err := cache.Read(linuxUser)
		if err != nil {
			// checkMappings reports this for mapped Linux users; for
			// others, keys that may still authorize logins went unseen.
			if !mapped[linuxUser] {
				r.problem("Cannot read cached keys for %s, which no mapping covers, so whether they still authorize logins was not checked: %v", linuxUser, err)
			}
			continue
		}
		counts := map[string]int{}
		outdated := map[grant]int{}
		untagged := 0
		for _, line := range strings.Split(string(keycache.Active(data, r.Now, pol.login(linuxUser))), "\n") {
			if ignoredBySSHD(line) || !validKey(line) {
				continue
			}
			e, ok, err := keycache.ParseLine(line)
			switch {
			case err != nil || !ok:
				untagged++
			case !configured[linuxUser+"\x00"+e.GitHubUser]:
				counts[e.GitHubUser]++
			case !configured[linuxUser+"\x00"+e.GitHubUser+"\x00"+e.From]:
				// The mapping's from= changed since the last sync.
				outdated[grant{e.GitHubUser, e.From}]++
			}
		}
		for _, gh := range slices.Sorted(maps.Keys(counts)) {
			r.problem("%s <- %s: not in the config but %d cached key(s) still authorize logins; run 'sudo gh-sks sync' to revoke them", linuxUser, gh, counts[gh])
		}
		for _, g := range slices.SortedFunc(maps.Keys(outdated), func(a, b grant) int {
			return cmp.Or(cmp.Compare(a.gh, b.gh), cmp.Compare(a.from, b.from))
		}) {
			r.problem("%s <- %s: %d cached key(s) still authorize logins %s, but the config now has a different from= restriction; run 'sudo gh-sks sync' to apply it", linuxUser, g.gh, outdated[g], fromText(g.from))
		}
		if untagged > 0 {
			r.problem("%s: %d cached key(s) not added by gh-sks still authorize logins; run 'sudo gh-sks sync' to remove them", linuxUser, untagged)
		}
	}
}
