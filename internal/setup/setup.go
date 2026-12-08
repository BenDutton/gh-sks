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
	"strconv"
	"syscall"

	"github.com/BenDutton/gh-sks/internal/atomicfile"
	"github.com/BenDutton/gh-sks/internal/legacy"
)

//go:embed units/gh-sks.service units/gh-sks.timer
var units embed.FS

// ServiceUser runs the sync service and sshd's AuthorizedKeysCommand.
const ServiceUser = "gh-sks"

// Paths holds every filesystem location gh-sks touches.
type Paths struct {
	Binary      string
	ConfigDir   string
	ConfigFile  string
	StateDir    string
	CacheDir    string
	LockFile    string
	SystemdDir  string
	SSHDConfig  string
	SSHDDropIn  string
	LegacyGlobs []string
	LegacyLock  string
}

// Default is the standard installation layout.
var Default = Paths{
	Binary:      "/usr/local/bin/gh-sks",
	ConfigDir:   "/etc/gh-sks",
	ConfigFile:  "/etc/gh-sks/github_authorized_users",
	StateDir:    "/var/lib/gh-sks",
	CacheDir:    "/var/lib/gh-sks/keys",
	LockFile:    "/var/lib/gh-sks/sync.lock",
	SystemdDir:  "/etc/systemd/system",
	SSHDConfig:  "/etc/ssh/sshd_config",
	SSHDDropIn:  "/etc/ssh/sshd_config.d/10-gh-sks.conf",
	LegacyGlobs: legacy.DefaultGlobs,
	LegacyLock:  "/var/lock/gh-sks.lock",
}

const configTemplate = `# /etc/gh-sks/github_authorized_users
#
# Maps Linux users to GitHub usernames whose public SSH keys may be used
# to log in as that Linux user.
#
# Format: <linux_user> <github_username>
# One mapping per line. Blank lines and comments (lines starting with #)
# are ignored. A GitHub user can be mapped to multiple Linux users and
# vice versa.
#
# Examples:
# azureuser octocat
# azureuser defunkt
# deploy torvalds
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

// Installer performs installation steps. Run executes external commands and
// can be replaced in tests.
type Installer struct {
	Paths Paths
	Log   *slog.Logger
	Run   func(ctx context.Context, name string, args ...string) error
}

// New returns an Installer using the default layout.
func New(log *slog.Logger) *Installer {
	return &Installer{Paths: Default, Log: log, Run: runCommand}
}

func runCommand(ctx context.Context, name string, args ...string) error {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		if msg := bytes.TrimSpace(out); len(msg) > 0 {
			return fmt.Errorf("%s %v: %w: %s", name, args, err, msg)
		}
		return fmt.Errorf("%s %v: %w", name, args, err)
	}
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
	if err := in.ensureConfig(); err != nil {
		return err
	}
	for _, dir := range []string{p.StateDir, p.CacheDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		if err := os.Chown(dir, uid, gid); err != nil {
			return err
		}
	}
	if err := in.installUnits(ctx); err != nil {
		return err
	}

	// Populate the cache before sshd relies on it and before legacy keys are
	// removed, so nobody loses access mid-install.
	syncErr := in.Run(ctx, "systemctl", "start", "gh-sks.service")
	if syncErr != nil {
		in.Log.Warn("initial sync failed; check 'journalctl -u gh-sks'", "err", syncErr)
	}
	if err := in.Run(ctx, "systemctl", "enable", "--now", "gh-sks.timer"); err != nil {
		return err
	}
	in.Log.Info("enabled gh-sks.timer")

	sshdOK, err := in.installSSHD(ctx)
	if err != nil {
		return err
	}

	switch {
	case syncErr != nil:
		in.Log.Warn("legacy authorized_keys blocks left in place because the initial sync failed; rerun 'gh-sks install' once it succeeds")
	case !sshdOK:
		in.Log.Warn("legacy authorized_keys blocks left in place because sshd may not use gh-sks; fix the warnings above and rerun 'gh-sks install'")
	default:
		if err := legacy.StripAll(p.LegacyGlobs, in.Log); err != nil {
			return err
		}
		_ = os.Remove(p.LegacyLock)
	}
	in.Log.Info("installation complete", "config", p.ConfigFile)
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
		in.Log.Info("created system user", "user", ServiceUser)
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
	if err := atomicfile.Write(target, data, 0o755, 0, 0, os.Chown); err != nil {
		return err
	}
	in.Log.Info("installed binary", "path", target)
	return nil
}

func (in *Installer) ensureConfig() error {
	p := in.Paths
	if err := os.MkdirAll(p.ConfigDir, 0o755); err != nil {
		return err
	}
	if _, err := os.Stat(p.ConfigFile); err == nil {
		in.Log.Info("keeping existing config", "path", p.ConfigFile)
		return nil
	}
	if err := atomicfile.Write(p.ConfigFile, []byte(configTemplate), 0o644, -1, -1, nil); err != nil {
		return err
	}
	in.Log.Info("created config", "path", p.ConfigFile)
	return nil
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
	in.Log.Info("installed systemd units")
	return nil
}

// CheckBinaryPermissions verifies that path and every parent directory up to /
// are owned by root and not group- or world-writable, as required by OpenSSH
// for AuthorizedKeysCommand.
func CheckBinaryPermissions(path string) []string {
	abs, err := filepath.Abs(path)
	if err != nil {
		return []string{fmt.Sprintf("cannot resolve %s: %v", path, err)}
	}
	var issues []string
	for cur := abs; ; cur = filepath.Dir(cur) {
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

// installSSHD writes the sshd drop-in. ok reports whether sshd_config looks
// like it will actually use the drop-in.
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
	if err := atomicfile.Write(p.SSHDDropIn, []byte(SSHDDropIn(p.Binary)), 0o644, -1, -1, nil); err != nil {
		return false, err
	}
	if err := in.Run(ctx, sshdPath(), "-t"); err != nil {
		_ = os.Remove(p.SSHDDropIn)
		return false, fmt.Errorf("sshd rejected the gh-sks config (drop-in removed): %w", err)
	}
	in.Log.Info("installed sshd drop-in", "path", p.SSHDDropIn)
	in.reloadSSHD(ctx)
	return ok, nil
}

func sshdPath() string {
	if p, err := exec.LookPath("sshd"); err == nil {
		return p
	}
	return "/usr/sbin/sshd"
}

// reloadSSHD reloads whichever sshd unit is running. Socket-activated sshd
// reads its config per connection and needs no reload.
func (in *Installer) reloadSSHD(ctx context.Context) {
	for _, unit := range []string{"ssh.service", "sshd.service"} {
		if in.Run(ctx, "systemctl", "is-active", "--quiet", unit) != nil {
			continue
		}
		if err := in.Run(ctx, "systemctl", "reload", unit); err != nil {
			in.Log.Warn("failed to reload sshd; reload it manually", "unit", unit, "err", err)
			return
		}
		in.Log.Info("reloaded sshd", "unit", unit)
		return
	}
	in.Log.Info("no running sshd service found; new connections will use the updated config")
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
		in.Log.Info("removed sshd drop-in", "path", p.SSHDDropIn)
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
	in.Log.Info("removed systemd units")

	collect(legacy.StripAll(p.LegacyGlobs, in.Log))
	_ = os.Remove(p.LegacyLock)

	for _, dir := range []string{p.StateDir, p.ConfigDir} {
		if err := os.RemoveAll(dir); err != nil {
			collect(err)
		} else {
			in.Log.Info("removed directory", "path", dir)
		}
	}

	if _, err := user.Lookup(ServiceUser); err == nil {
		if err := in.Run(ctx, "userdel", ServiceUser); err != nil {
			in.Log.Warn("failed to remove system user", "user", ServiceUser, "err", err)
		} else {
			in.Log.Info("removed system user", "user", ServiceUser)
		}
	}

	if err := os.Remove(p.Binary); err == nil {
		in.Log.Info("removed binary", "path", p.Binary)
	} else if !errors.Is(err, fs.ErrNotExist) {
		collect(err)
	}
	return errors.Join(errs...)
}
