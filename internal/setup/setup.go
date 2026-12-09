//go:build unix

// Package setup installs and removes gh-sks system integration: the service
// account, systemd units, and the sshd AuthorizedKeysCommand drop-in.
package setup

import (
	"bufio"
	"bytes"
	"context"
	"embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/BenDutton/gh-sks/internal/atomicfile"
	"github.com/BenDutton/gh-sks/internal/config"
	"github.com/BenDutton/gh-sks/internal/legacy"
)

//go:embed units/gh-sks.service units/gh-sks.timer
var units embed.FS

// ServiceUser runs the sync service and sshd's AuthorizedKeysCommand.
const ServiceUser = "gh-sks"

// Paths holds every filesystem location gh-sks touches.
type Paths struct {
	Binary     string
	ConfigDir  string
	ConfigFile string
	// SettingsFile holds global options such as max_stale. It is optional.
	SettingsFile string
	StateDir     string
	CacheDir     string
	LockFile     string
	StateFile    string
	HistoryFile  string
	CacheLock    string
	SystemdDir   string
	SSHDConfig   string
	SSHDDropIn   string
	LegacyGlobs  []string
	PasswdFile   string
	LegacyLock   string
}

// Default is the standard installation layout.
var Default = Paths{
	Binary:       "/usr/local/bin/gh-sks",
	ConfigDir:    "/etc/gh-sks",
	ConfigFile:   "/etc/gh-sks/github_authorized_users",
	SettingsFile: "/etc/gh-sks/gh-sks.conf",
	StateDir:     "/var/lib/gh-sks",
	CacheDir:     "/var/lib/gh-sks/keys",
	LockFile:     "/var/lib/gh-sks/sync.lock",
	StateFile:    "/var/lib/gh-sks/status.json",
	HistoryFile:  "/var/lib/gh-sks/fingerprints",
	CacheLock:    "/var/lib/gh-sks/cache.lock",
	SystemdDir:   "/etc/systemd/system",
	SSHDConfig:   "/etc/ssh/sshd_config",
	SSHDDropIn:   "/etc/ssh/sshd_config.d/10-gh-sks.conf",
	LegacyGlobs:  legacy.DefaultGlobs,
	PasswdFile:   "/etc/passwd",
	LegacyLock:   "/var/lock/gh-sks.lock",
}

const configTemplate = `# /etc/gh-sks/github_authorized_users
#
# Maps Linux users to GitHub usernames whose public SSH keys may be used
# to log in as that Linux user.
#
# Format: <linux_user> <github_username> [expires=<RFC 3339 time>]
#         [from=<addresses>] [max_stale=<duration>]
# One mapping per line. Blank lines and comments (lines starting with #)
# are ignored. A GitHub user can be mapped to multiple Linux users and
# vice versa. A mapping with expires= stops authorizing new logins at
# that time, e.g. expires=2025-06-30T17:00:00Z. A mapping with from=
# only accepts logins from the listed IPv4/IPv6 addresses and CIDR
# ranges, e.g. from=10.8.0.0/16,203.0.113.7.
#
# Cached keys stop being served if they have not synced from GitHub within
# max_stale (default 7d, or max_stale in /etc/gh-sks/gh-sks.conf). Set
# max_stale= on a mapping to override it, e.g. max_stale=24h, or
# max_stale=off to disable the check.
#
# Examples:
# azureuser octocat
# azureuser defunkt
# deploy torvalds expires=2025-06-30T17:00:00Z
# deploy contractor from=10.8.0.0/16,203.0.113.7
# deploy ci-bot max_stale=off
`

// SSHDDropIn returns the sshd configuration that delegates key lookup to
// gh-sks.
func SSHDDropIn(binary string) string {
	return "# Managed by gh-sks. Removed by 'gh-sks uninstall'.\n" +
		"AuthorizedKeysCommand " + binary + " keys %u\n" +
		"AuthorizedKeysCommandUser " + ServiceUser + "\n"
}

var (
	includeRE = regexp.MustCompile(`(?i)^\s*Include\s+.*sshd_config\.d`)
	akcRE     = regexp.MustCompile(`(?i)^\s*AuthorizedKeysCommand\s`)
)

// SSHDConfigIssues inspects the main sshd_config and reports problems that
// would stop the drop-in from taking effect.
func SSHDConfigIssues(r io.Reader) []string {
	var issues []string
	included := false
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		if includeRE.MatchString(line) {
			included = true
		}
		// sshd uses the first value it sees, so a directive before the
		// Include wins over ours.
		if !included && akcRE.MatchString(line) {
			issues = append(issues, "AuthorizedKeysCommand is already set before the sshd_config.d Include; remove it so gh-sks can take effect")
		}
	}
	if !included {
		issues = append(issues, "sshd_config does not include sshd_config.d; add 'Include /etc/ssh/sshd_config.d/*.conf' near the top")
	}
	return issues
}

// EffectiveSSHDIssues inspects the output of "sshd -T" and reports if the
// effective AuthorizedKeysCommand or AuthorizedKeysCommandUser does not match
// gh-sks (for example when an earlier drop-in or Match block overrides it).
func EffectiveSSHDIssues(sshdT []byte, binary string) []string {
	wantCmd := binary + " keys %u"
	var gotCmd, gotUser string
	sc := bufio.NewScanner(bytes.NewReader(sshdT))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		key, val, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		switch strings.ToLower(key) {
		case "authorizedkeyscommand":
			gotCmd = strings.Join(strings.Fields(val), " ")
		case "authorizedkeyscommanduser":
			gotUser = strings.TrimSpace(val)
		}
	}
	var issues []string
	if gotCmd != wantCmd {
		issues = append(issues, fmt.Sprintf("effective AuthorizedKeysCommand is %q, want %q", gotCmd, wantCmd))
	}
	if gotUser != ServiceUser {
		issues = append(issues, fmt.Sprintf("effective AuthorizedKeysCommandUser is %q, want %q", gotUser, ServiceUser))
	}
	return issues
}

// Installer performs installation steps. Run and RunOutput execute external
// commands and can be replaced in tests.
type Installer struct {
	Paths     Paths
	Log       *slog.Logger
	Run       func(ctx context.Context, name string, args ...string) error
	RunOutput func(ctx context.Context, name string, args ...string) ([]byte, error)
}

// New returns an Installer using the default layout.
func New(log *slog.Logger) *Installer {
	return &Installer{Paths: Default, Log: log, Run: runCommand, RunOutput: runCommandOutput}
}

func runCommand(ctx context.Context, name string, args ...string) error {
	_, err := runCommandOutput(ctx, name, args...)
	return err
}

func runCommandOutput(ctx context.Context, name string, args ...string) ([]byte, error) {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		if msg := bytes.TrimSpace(out); len(msg) > 0 {
			return out, fmt.Errorf("%s %v: %w: %s", name, args, err, msg)
		}
		return out, fmt.Errorf("%s %v: %w", name, args, err)
	}
	return out, nil
}

func (in *Installer) runOutput(ctx context.Context, name string, args ...string) ([]byte, error) {
	if in.RunOutput != nil {
		return in.RunOutput(ctx, name, args...)
	}
	return runCommandOutput(ctx, name, args...)
}

// ensureOwnedDir creates dir if missing, opens it with O_DIRECTORY|O_NOFOLLOW
// so symlinks are rejected, and applies mode and ownership through the pinned fd.
func ensureOwnedDir(dir string, uid, gid int) error {
	if err := os.Mkdir(dir, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("opening directory %s: %w", dir, err)
	}
	defer syscall.Close(fd)
	if err := syscall.Fchmod(fd, 0o755); err != nil {
		return fmt.Errorf("chmod %s: %w", dir, err)
	}
	if uid >= 0 && gid >= 0 {
		if err := syscall.Fchown(fd, uid, gid); err != nil {
			return fmt.Errorf("chown %s: %w", dir, err)
		}
	}
	return nil
}

// ErrLegacyLocked is returned when the v1 lock file is held by a running sync.
var ErrLegacyLocked = errors.New("legacy sync lock is held by another process")

// acquireLegacyLock acquires an exclusive non-blocking flock on path if path
// or its parent directory exists. It returns a release callback (which removes
// the lock file when remove is true or when this call created it, then unlocks
// and closes the descriptor) or nil when no lock path is configured or its
// parent directory does not exist.
func acquireLegacyLock(path string) (func(remove bool), error) {
	if path == "" {
		return nil, nil
	}
	for range 3 {
		existed := true
		f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if errors.Is(err, fs.ErrNotExist) {
			existed = false
			f, err = os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o644)
			if errors.Is(err, fs.ErrExist) {
				continue
			}
		}
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil, nil
			}
			return nil, fmt.Errorf("opening legacy lock %s: %w", path, err)
		}

		fi, err := f.Stat()
		if err != nil {
			f.Close()
			return nil, fmt.Errorf("stating legacy lock %s: %w", path, err)
		}
		if !fi.Mode().IsRegular() {
			f.Close()
			return nil, fmt.Errorf("legacy lock %s is not a regular file", path)
		}

		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			f.Close()
			if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
				return nil, fmt.Errorf("%s: %w; wait for the running v1 sync to finish and retry", path, ErrLegacyLocked)
			}
			return nil, fmt.Errorf("locking legacy lock %s: %w", path, err)
		}

		pathFi, statErr := os.Lstat(path)
		if statErr != nil || !os.SameFile(fi, pathFi) {
			_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
			f.Close()
			continue
		}

		return func(remove bool) {
			if remove || !existed {
				_ = os.Remove(path)
			}
			_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
			_ = f.Close()
		}, nil
	}
	return nil, fmt.Errorf("acquiring legacy lock %s: file changed concurrently", path)
}

func (in *Installer) stripLegacy() error {
	release, err := acquireLegacyLock(in.Paths.LegacyLock)
	if err != nil {
		return err
	}
	removeLock := false
	if release != nil {
		defer func() {
			release(removeLock)
		}()
	}

	paths := legacy.ExpandGlobs(in.Paths.LegacyGlobs)
	paths = append(paths, legacy.PasswdAuthorizedKeys(in.Paths.PasswdFile)...)
	if err := legacy.StripPaths(paths, in.Log); err != nil {
		return err
	}
	removeLock = true
	return nil
}

// Install sets up (or upgrades) gh-sks. self is the path of the running
// binary, which is copied into place if it is not already there.
func (in *Installer) Install(ctx context.Context, self string) error {
	p := in.Paths

	uid, gid, err := in.ensureUser(ctx)
	if err != nil {
		return err
	}
	if err := in.installBinary(self); err != nil {
		return err
	}
	if err := in.ensureConfig(uid, gid); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p.StateDir), 0o755); err != nil {
		return err
	}
	for _, dir := range []string{p.StateDir, p.CacheDir} {
		if err := ensureOwnedDir(dir, uid, gid); err != nil {
			return err
		}
	}
	if err := in.installUnits(ctx); err != nil {
		return err
	}

	// Restart (not start) so an in-flight v1 sync cannot satisfy the check
	// without running v2 and populating its cache.
	in.Log.Info("Running initial key sync")
	syncErr := in.Run(ctx, "systemctl", "restart", "gh-sks.service")
	if syncErr != nil {
		in.Log.Warn("Initial sync failed; check 'journalctl -u gh-sks'", "err", syncErr)
	}
	if err := in.Run(ctx, "systemctl", "enable", "--now", "gh-sks.timer"); err != nil {
		return err
	}
	in.Log.Info("Enabled gh-sks.timer")

	sshdOK, err := in.installSSHD(ctx)
	if err != nil {
		return err
	}

	switch {
	case syncErr != nil:
		in.Log.Warn("Legacy authorized_keys blocks left in place because the initial sync failed; rerun 'gh-sks install' once it succeeds")
	case !sshdOK:
		in.Log.Warn("Legacy authorized_keys blocks left in place because sshd may not use gh-sks; fix the warnings above and rerun 'gh-sks install'")
	default:
		if err := in.stripLegacy(); err != nil {
			return err
		}
	}
	in.Log.Info("Installation complete", "config", p.ConfigFile)
	return nil
}

func (in *Installer) ensureUser(ctx context.Context) (int, int, error) {
	u, err := user.Lookup(ServiceUser)
	if err != nil {
		var unknown user.UnknownUserError
		if !errors.As(err, &unknown) {
			return 0, 0, err
		}
		args := []string{"--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent", "--shell", nologin(), ServiceUser}
		if err := in.Run(ctx, "useradd", args...); err != nil {
			return 0, 0, fmt.Errorf("creating %s user: %w", ServiceUser, err)
		}
		in.Log.Info("Created system user", "user", ServiceUser)
		if u, err = user.Lookup(ServiceUser); err != nil {
			return 0, 0, err
		}
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return 0, 0, err
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return 0, 0, err
	}
	return uid, gid, nil
}

func nologin() string {
	for _, p := range []string{"/usr/sbin/nologin", "/sbin/nologin"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return "/bin/false"
}

func (in *Installer) installBinary(self string) error {
	target := in.Paths.Binary
	if resolved, err := filepath.EvalSymlinks(target); err == nil && resolved == self {
		return nil
	}
	data, err := os.ReadFile(self)
	if err != nil {
		return err
	}
	if err := atomicfile.Write(target, data, 0o755, 0, 0, (*os.File).Chown); err != nil {
		return err
	}
	in.Log.Info("Installed binary", "path", target)
	return nil
}

func (in *Installer) ensureConfig(uid, gid int) error {
	p := in.Paths
	if err := os.MkdirAll(p.ConfigDir, 0o755); err != nil {
		return err
	}
	if err := os.Chmod(p.ConfigDir, 0o755); err != nil {
		return err
	}
	// The optional settings file is read by the same unprivileged commands
	// as the mapping file, so repair an existing one the same way; an
	// unreadable one would silently fall back to the default max_stale.
	if p.SettingsFile != "" {
		f, err := os.OpenFile(p.SettingsFile, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		switch {
		case err == nil:
			err = in.ensureConfigReadable(f, uid, gid, (*os.File).Chown)
			f.Close()
			if err != nil {
				return err
			}
		case !errors.Is(err, fs.ErrNotExist):
			return fmt.Errorf("opening settings %s: %w", p.SettingsFile, err)
		}
	}
	f, err := os.OpenFile(p.ConfigFile, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err == nil {
		defer f.Close()
		if err := in.ensureConfigReadable(f, uid, gid, (*os.File).Chown); err != nil {
			return err
		}
		in.Log.Info("Keeping existing config", "path", p.ConfigFile)
		return nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("opening config %s: %w", p.ConfigFile, err)
	}
	if err := atomicfile.Write(p.ConfigFile, []byte(configTemplate), 0o644, -1, -1, nil); err != nil {
		return err
	}
	in.Log.Info("Created config", "path", p.ConfigFile)
	return nil
}

// ensureConfigReadable ensures an existing config file can be read by the
// service user (uid, gid) without making it world-readable. For example, a v1
// config owned by root:root with mode 0600 is updated to root:gh-sks 0640.
func (in *Installer) ensureConfigReadable(f *os.File, uid, gid int, chown atomicfile.ChownFunc) error {
	fi, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stating config %s: %w", f.Name(), err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("config %s is not a regular file", f.Name())
	}
	if uid < 0 || gid < 0 {
		return nil
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	perm := fi.Mode().Perm()
	switch {
	case st.Uid == uint32(uid):
		if perm&0o400 != 0 {
			return nil
		}
		newPerm := perm | 0o400
		if err := f.Chmod(newPerm); err != nil {
			return fmt.Errorf("updating permissions on %s for %s: %w", f.Name(), ServiceUser, err)
		}
		in.Log.Info("Updated config permissions for service user", "path", f.Name(), "user", ServiceUser, "mode", fmt.Sprintf("%04o", newPerm))
		return nil
	case st.Gid == uint32(gid):
		if perm&0o040 != 0 {
			return nil
		}
		newPerm := perm | 0o040
		if err := f.Chmod(newPerm); err != nil {
			return fmt.Errorf("updating permissions on %s for %s: %w", f.Name(), ServiceUser, err)
		}
		in.Log.Info("Updated config permissions for service user", "path", f.Name(), "user", ServiceUser, "mode", fmt.Sprintf("%04o", newPerm))
		return nil
	default:
		if perm&0o004 != 0 {
			return nil
		}
		if chown != nil {
			if err := chown(f, int(st.Uid), gid); err != nil {
				return fmt.Errorf("updating group ownership on %s for %s: %w", f.Name(), ServiceUser, err)
			}
		}
		newPerm := perm | 0o040
		if err := f.Chmod(newPerm); err != nil {
			return fmt.Errorf("updating permissions on %s for %s: %w", f.Name(), ServiceUser, err)
		}
		in.Log.Info("Updated config permissions for service user", "path", f.Name(), "user", ServiceUser, "mode", fmt.Sprintf("%04o", newPerm))
		return nil
	}
}

func (in *Installer) installUnits(ctx context.Context) error {
	for _, name := range []string{"gh-sks.service", "gh-sks.timer"} {
		data, err := units.ReadFile("units/" + name)
		if err != nil {
			return err
		}
		data = bytes.ReplaceAll(data, []byte(Default.Binary), []byte(in.Paths.Binary))
		if err := atomicfile.Write(filepath.Join(in.Paths.SystemdDir, name), data, 0o644, -1, -1, nil); err != nil {
			return err
		}
	}
	if err := in.Run(ctx, "systemctl", "daemon-reload"); err != nil {
		return err
	}
	in.Log.Info("Installed systemd units")
	return nil
}

// CheckBinaryPermissions verifies that the resolved path and every parent
// directory up to / are owned by root and not group- or world-writable, as
// required by OpenSSH for AuthorizedKeysCommand.
func CheckBinaryPermissions(path string) []string {
	abs, err := filepath.Abs(path)
	if err != nil {
		return []string{fmt.Sprintf("cannot resolve %s: %v", path, err)}
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return []string{fmt.Sprintf("cannot resolve %s: %v", abs, err)}
	}
	var issues []string
	for cur := resolved; ; cur = filepath.Dir(cur) {
		fi, err := os.Stat(cur)
		if err != nil {
			issues = append(issues, fmt.Sprintf("cannot stat %s: %v", cur, err))
		} else {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
				issues = append(issues, fmt.Sprintf("%s is owned by uid %d (OpenSSH requires root ownership for AuthorizedKeysCommand)", cur, st.Uid))
			}
			if perm := fi.Mode().Perm(); perm&0o022 != 0 {
				issues = append(issues, fmt.Sprintf("%s has mode %04o (OpenSSH rejects group/world-writable paths for AuthorizedKeysCommand; chmod go-w %s)", cur, perm, cur))
			}
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
	}
	return issues
}

// installSSHD writes the sshd drop-in. ok reports whether sshd is verified to
// use the drop-in and has been reloaded.
func (in *Installer) installSSHD(ctx context.Context) (ok bool, err error) {
	p := in.Paths
	ok = true
	if f, err := os.Open(p.SSHDConfig); err == nil {
		for _, issue := range SSHDConfigIssues(f) {
			in.Log.Warn(issue, "path", p.SSHDConfig)
			ok = false
		}
		f.Close()
	}
	for _, issue := range CheckBinaryPermissions(p.Binary) {
		in.Log.Warn(issue)
		ok = false
	}

	if err := os.MkdirAll(filepath.Dir(p.SSHDDropIn), 0o755); err != nil {
		return false, err
	}
	prevDropIn, prevErr := os.ReadFile(p.SSHDDropIn)
	if prevErr != nil && !errors.Is(prevErr, fs.ErrNotExist) {
		return false, prevErr
	}
	hadPrev := prevErr == nil

	if err := atomicfile.Write(p.SSHDDropIn, []byte(SSHDDropIn(p.Binary)), 0o644, -1, -1, nil); err != nil {
		return false, err
	}
	if err := in.Run(ctx, SSHDPath(), "-t"); err != nil {
		if hadPrev {
			_ = atomicfile.Write(p.SSHDDropIn, prevDropIn, 0o644, -1, -1, nil)
			return false, fmt.Errorf("sshd rejected the gh-sks config (previous drop-in restored): %w", err)
		}
		_ = os.Remove(p.SSHDDropIn)
		return false, fmt.Errorf("sshd rejected the gh-sks config (drop-in removed): %w", err)
	}
	in.Log.Info("Installed sshd drop-in", "path", p.SSHDDropIn)
	if !in.verifyEffectiveSSHD(ctx) {
		ok = false
	}
	if !in.reloadSSHD(ctx) {
		ok = false
	}
	return ok, nil
}

func (in *Installer) verifyEffectiveSSHD(ctx context.Context) bool {
	p := in.Paths
	sshd := SSHDPath()
	ok := true
	checked := false

	check := func(label string, args ...string) bool {
		out, err := in.runOutput(ctx, sshd, args...)
		if err != nil {
			return false
		}
		checked = true
		for _, issue := range EffectiveSSHDIssues(out, p.Binary) {
			in.Log.Warn(issue, "context", label)
			ok = false
		}
		return true
	}

	if !check("global", "-T") {
		in.Log.Debug("Global sshd -T failed; checking with Match connection context")
	}

	var users []string
	if cfg, err := config.Load(p.ConfigFile); err == nil {
		for _, m := range cfg.Mappings {
			users = append(users, m.LinuxUser)
		}
		slices.Sort(users)
		users = slices.Compact(users)
	}
	for _, u := range users {
		if !check("user="+u, "-T", "-C", fmt.Sprintf("user=%s,host=localhost,addr=127.0.0.1", u)) {
			in.Log.Warn("Failed to verify effective sshd config for user", "linux_user", u)
			ok = false
		}
	}
	if !checked {
		if !check("default", "-T", "-C", "user=root,host=localhost,addr=127.0.0.1") {
			in.Log.Warn("Failed to verify effective sshd config with sshd -T")
			return false
		}
	}
	return ok
}

// SSHDPath returns the sshd binary to query.
func SSHDPath() string {
	if p, err := exec.LookPath("sshd"); err == nil {
		return p
	}
	return "/usr/sbin/sshd"
}

// reloadSSHD reloads whichever sshd unit is running. It returns true only when
// an active sshd service was reloaded or a socket-activated sshd unit is
// confirmed active (which reads sshd_config per connection).
func (in *Installer) reloadSSHD(ctx context.Context) bool {
	for _, unit := range []string{"ssh.service", "sshd.service"} {
		if in.Run(ctx, "systemctl", "is-active", "--quiet", unit) != nil {
			continue
		}
		if err := in.Run(ctx, "systemctl", "reload", unit); err != nil {
			in.Log.Warn("Failed to reload sshd; reload it manually", "unit", unit, "err", err)
			return false
		}
		in.Log.Info("Reloaded sshd", "unit", unit)
		return true
	}
	for _, unit := range []string{"ssh.socket", "sshd.socket"} {
		if in.Run(ctx, "systemctl", "is-active", "--quiet", unit) == nil {
			in.Log.Info("Socket-activated sshd active; new connections will use the updated config", "unit", unit)
			return true
		}
	}
	in.Log.Warn("No active ssh/sshd service or socket unit found; reload sshd manually")
	return false
}

// Uninstall removes everything Install created, plus legacy managed blocks.
func (in *Installer) Uninstall(ctx context.Context) error {
	p := in.Paths
	var errs []error
	collect := func(err error) {
		if err != nil {
			errs = append(errs, err)
		}
	}

	if err := os.Remove(p.SSHDDropIn); err == nil {
		in.Log.Info("Removed sshd drop-in", "path", p.SSHDDropIn)
		in.reloadSSHD(ctx)
	} else if !errors.Is(err, fs.ErrNotExist) {
		collect(err)
	}

	_ = in.Run(ctx, "systemctl", "disable", "--now", "gh-sks.timer")
	_ = in.Run(ctx, "systemctl", "stop", "gh-sks.service")
	for _, name := range []string{"gh-sks.service", "gh-sks.timer"} {
		if err := os.Remove(filepath.Join(p.SystemdDir, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			collect(err)
		}
	}
	_ = in.Run(ctx, "systemctl", "daemon-reload")
	in.Log.Info("Removed systemd units")

	if err := in.stripLegacy(); err != nil {
		collect(err)
		in.Log.Warn("Keeping binary and config so you can retry 'gh-sks uninstall' after resolving legacy cleanup errors")
		return errors.Join(errs...)
	}

	for _, dir := range []string{p.StateDir, p.ConfigDir} {
		if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err := os.RemoveAll(dir); err != nil {
			collect(err)
		} else {
			in.Log.Info("Removed directory", "path", dir)
		}
	}

	if _, err := user.Lookup(ServiceUser); err == nil {
		if err := in.Run(ctx, "userdel", ServiceUser); err != nil {
			in.Log.Warn("Failed to remove system user", "user", ServiceUser, "err", err)
		} else {
			in.Log.Info("Removed system user", "user", ServiceUser)
		}
	}

	if err := os.Remove(p.Binary); err == nil {
		in.Log.Info("Removed binary", "path", p.Binary)
	} else if !errors.Is(err, fs.ErrNotExist) {
		collect(err)
	}
	return errors.Join(errs...)
}
