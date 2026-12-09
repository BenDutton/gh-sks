//go:build unix

package setup

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/BenDutton/gh-sks/internal/legacy"
)

func TestSSHDConfigIssues(t *testing.T) {
	tests := []struct {
		name   string
		config string
		want   int
	}{
		{"debian default", "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication no\n", 0},
		{"no include", "PasswordAuthentication no\n", 1},
		{"existing command wins", "AuthorizedKeysCommand /bin/other %u\nInclude /etc/ssh/sshd_config.d/*.conf\n", 1},
		{"command after include is fine", "include /etc/ssh/sshd_config.d/*.conf\nAuthorizedKeysCommand /bin/other\n", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := SSHDConfigIssues(strings.NewReader(tt.config)); len(got) != tt.want {
				t.Errorf("issues = %q, want %d", got, tt.want)
			}
		})
	}
}

func TestCheckBinaryPermissionsDetectsGroupWritable(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "bin")
	if err := os.MkdirAll(dir, 0o775); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o775); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "gh-sks")
	if err := os.WriteFile(bin, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}

	issues := CheckBinaryPermissions(bin)
	foundMode := false
	for _, issue := range issues {
		if strings.Contains(issue, dir) && strings.Contains(issue, "0775") {
			foundMode = true
		}
	}
	if !foundMode {
		t.Errorf("expected group-writable warning for %s, got %q", dir, issues)
	}
}

func TestUninstallRemovesArtifacts(t *testing.T) {
	root := t.TempDir()
	p := Paths{
		Binary:      filepath.Join(root, "bin", "gh-sks"),
		ConfigDir:   filepath.Join(root, "etc", "gh-sks"),
		ConfigFile:  filepath.Join(root, "etc", "gh-sks", "github_authorized_users"),
		StateDir:    filepath.Join(root, "var", "lib", "gh-sks"),
		CacheDir:    filepath.Join(root, "var", "lib", "gh-sks", "keys"),
		LockFile:    filepath.Join(root, "var", "lib", "gh-sks", "sync.lock"),
		SystemdDir:  filepath.Join(root, "etc", "systemd", "system"),
		SSHDConfig:  filepath.Join(root, "etc", "ssh", "sshd_config"),
		SSHDDropIn:  filepath.Join(root, "etc", "ssh", "sshd_config.d", "10-gh-sks.conf"),
		LegacyGlobs: []string{filepath.Join(root, "home", "*", ".ssh", "authorized_keys")},
		LegacyLock:  filepath.Join(root, "var", "lock", "gh-sks.lock"),
	}
	for _, f := range []string{
		p.Binary, p.ConfigFile, filepath.Join(p.CacheDir, "alice"),
		filepath.Join(p.SystemdDir, "gh-sks.service"),
		filepath.Join(p.SystemdDir, "gh-sks.timer"),
		p.SSHDDropIn, p.LegacyLock,
	} {
		if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ak := filepath.Join(root, "home", "alice", ".ssh", "authorized_keys")
	if err := os.MkdirAll(filepath.Dir(ak), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ak, []byte("ssh-rsa keep\n"+legacy.MarkerBegin+"\nssh-ed25519 drop\n"+legacy.MarkerEnd+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	in := &Installer{
		Paths: p,
		Log:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Run:   func(context.Context, string, ...string) error { return nil },
	}
	if err := in.Uninstall(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, gone := range []string{p.Binary, p.ConfigDir, p.StateDir, p.SSHDDropIn, p.LegacyLock} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Errorf("%s still exists after Uninstall", gone)
		}
	}
	if got, _ := os.ReadFile(ak); string(got) != "ssh-rsa keep\n" {
		t.Errorf("authorized_keys = %q, want manual key preserved", got)
	}
}

func TestEnsureOwnedDirRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "keys")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := ensureOwnedDir(link, -1, -1); err == nil {
		t.Fatal("ensureOwnedDir succeeded on symlink, want error")
	}
}

func TestEffectiveSSHDIssues(t *testing.T) {
	bin := "/usr/local/bin/gh-sks"
	okOut := "port 22\nauthorizedkeyscommand /usr/local/bin/gh-sks keys %u\nauthorizedkeyscommanduser gh-sks\n"
	if got := EffectiveSSHDIssues([]byte(okOut), bin); len(got) != 0 {
		t.Errorf("valid sshd -T reported issues: %q", got)
	}
	overridden := "authorizedkeyscommand /usr/bin/other %u\nauthorizedkeyscommanduser gh-sks\n"
	if got := EffectiveSSHDIssues([]byte(overridden), bin); len(got) != 1 {
		t.Errorf("overridden command issues = %q, want 1", got)
	}
	wrongUser := "authorizedkeyscommand /usr/local/bin/gh-sks keys %u\nauthorizedkeyscommanduser root\n"
	if got := EffectiveSSHDIssues([]byte(wrongUser), bin); len(got) != 1 {
		t.Errorf("wrong user issues = %q, want 1", got)
	}
}

func TestInstallSSHDRestoresPreviousDropInOnFailure(t *testing.T) {
	root := t.TempDir()
	dropIn := filepath.Join(root, "sshd_config.d", "10-gh-sks.conf")
	if err := os.MkdirAll(filepath.Dir(dropIn), 0o755); err != nil {
		t.Fatal(err)
	}
	prev := "# previous working drop-in\n"
	if err := os.WriteFile(dropIn, []byte(prev), 0o644); err != nil {
		t.Fatal(err)
	}
	in := &Installer{
		Paths: Paths{Binary: "/usr/local/bin/gh-sks", SSHDDropIn: dropIn},
		Log:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Run: func(_ context.Context, _ string, args ...string) error {
			if len(args) > 0 && args[0] == "-t" {
				return errors.New("unrelated syntax error")
			}
			return nil
		},
	}
	if _, err := in.installSSHD(context.Background()); err == nil {
		t.Fatal("installSSHD = nil, want validation error")
	}
	if got, _ := os.ReadFile(dropIn); string(got) != prev {
		t.Errorf("drop-in = %q, want previous %q restored", got, prev)
	}

	// When no previous drop-in existed, validation failure should remove it.
	if err := os.Remove(dropIn); err != nil {
		t.Fatal(err)
	}
	if _, err := in.installSSHD(context.Background()); err == nil {
		t.Fatal("installSSHD = nil, want validation error")
	}
	if _, err := os.Stat(dropIn); !os.IsNotExist(err) {
		t.Errorf("newly created drop-in still exists after validation failure")
	}
}

func TestInstallSSHDGatesOnEffectiveConfigAndReload(t *testing.T) {
	root := t.TempDir()
	sshdCfg := filepath.Join(root, "sshd_config")
	if err := os.WriteFile(sshdCfg, []byte("Include /etc/ssh/sshd_config.d/*.conf\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dropIn := filepath.Join(root, "sshd_config.d", "10-gh-sks.conf")
	bin := "/usr/local/bin/gh-sks"

	newInstaller := func(reloadErr error, sshdT string) *Installer {
		return &Installer{
			Paths: Paths{Binary: bin, SSHDConfig: sshdCfg, SSHDDropIn: dropIn},
			Log:   slog.New(slog.NewTextHandler(io.Discard, nil)),
			Run: func(_ context.Context, name string, args ...string) error {
				if name == "systemctl" && len(args) > 0 && args[0] == "reload" {
					return reloadErr
				}
				return nil
			},
			RunOutput: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
				return []byte(sshdT), nil
			},
		}
	}

	ok, err := newInstaller(errors.New("reload failed"), "authorizedkeyscommand "+bin+" keys %u\nauthorizedkeyscommanduser gh-sks\n").installSSHD(context.Background())
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if ok {
		t.Error("installSSHD ok = true when reload failed, want false")
	}

	ok, err = newInstaller(nil, "authorizedkeyscommand /usr/bin/other %u\nauthorizedkeyscommanduser gh-sks\n").installSSHD(context.Background())
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if ok {
		t.Error("installSSHD ok = true when sshd -T reports another command, want false")
	}
}

func TestCheckBinaryPermissionsResolvesSymlinks(t *testing.T) {
	root := t.TempDir()
	realDir := filepath.Join(root, "writable")
	if err := os.Mkdir(realDir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(realDir, 0o777); err != nil {
		t.Fatal(err)
	}
	realBin := filepath.Join(realDir, "gh-sks")
	if err := os.WriteFile(realBin, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(root, "safe")
	if err := os.Mkdir(linkDir, 0o755); err != nil {
		t.Fatal(err)
	}
	linkBin := filepath.Join(linkDir, "gh-sks")
	if err := os.Symlink(realBin, linkBin); err != nil {
		t.Fatal(err)
	}

	issues := CheckBinaryPermissions(linkBin)
	foundWritable := false
	for _, issue := range issues {
		if strings.Contains(issue, "writable") && strings.Contains(issue, "group/world-writable") {
			foundWritable = true
			break
		}
	}
	if !foundWritable {
		t.Errorf("CheckBinaryPermissions(%s) = %v, expected issue mentioning resolved writable parent", linkBin, issues)
	}
}

func TestStripLegacyRespectsHeldLock(t *testing.T) {
	root := t.TempDir()
	lockPath := filepath.Join(root, "var", "lock", "gh-sks.lock")
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o755); err != nil {
		t.Fatal(err)
	}
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer lockFile.Close()
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}

	ak := filepath.Join(root, "home", "alice", ".ssh", "authorized_keys")
	if err := os.MkdirAll(filepath.Dir(ak), 0o700); err != nil {
		t.Fatal(err)
	}
	orig := "ssh-rsa keep\n" + legacy.MarkerBegin + "\nssh-ed25519 drop\n" + legacy.MarkerEnd + "\n"
	if err := os.WriteFile(ak, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}

	in := &Installer{
		Paths: Paths{
			LegacyGlobs: []string{filepath.Join(root, "home", "*", ".ssh", "authorized_keys")},
			LegacyLock:  lockPath,
		},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}

	err = in.stripLegacy()
	if !errors.Is(err, ErrLegacyLocked) {
		t.Fatalf("stripLegacy() err = %v, want ErrLegacyLocked", err)
	}
	if _, statErr := os.Stat(lockPath); statErr != nil {
		t.Errorf("LegacyLock was removed while held: %v", statErr)
	}
	if got, _ := os.ReadFile(ak); string(got) != orig {
		t.Errorf("authorized_keys modified while lock held: got %q", got)
	}

	// Releasing the lock allows cleanup to proceed and remove the lock file.
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	if err := in.stripLegacy(); err != nil {
		t.Fatalf("stripLegacy() after unlock err = %v", err)
	}
	if _, statErr := os.Stat(lockPath); !os.IsNotExist(statErr) {
		t.Errorf("LegacyLock still exists after stripLegacy succeeded")
	}
	if got, _ := os.ReadFile(ak); string(got) != "ssh-rsa keep\n" {
		t.Errorf("authorized_keys = %q, want manual key preserved", got)
	}
}

func TestStripLegacyRejectsSymlinkedLock(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	if err := os.WriteFile(target, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "gh-sks.lock")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	in := &Installer{
		Paths: Paths{LegacyLock: link},
		Log:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	if err := in.stripLegacy(); err == nil {
		t.Fatal("stripLegacy() succeeded on symlinked LegacyLock, want error")
	}
	if _, err := os.Lstat(link); err != nil {
		t.Errorf("symlinked LegacyLock was removed: %v", err)
	}
}

func TestUninstallFailsSafelyWhenLegacyLockHeld(t *testing.T) {
	root := t.TempDir()
	lockPath := filepath.Join(root, "var", "lock", "gh-sks.lock")
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o755); err != nil {
		t.Fatal(err)
	}
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
		lockFile.Close()
	}()
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}

	binPath := filepath.Join(root, "bin", "gh-sks")
	cfgDir := filepath.Join(root, "etc", "gh-sks")
	if err := os.MkdirAll(filepath.Dir(binPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binPath, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}

	in := &Installer{
		Paths: Paths{
			Binary:     binPath,
			ConfigDir:  cfgDir,
			StateDir:   filepath.Join(root, "var", "lib", "gh-sks"),
			SystemdDir: filepath.Join(root, "etc", "systemd", "system"),
			SSHDDropIn: filepath.Join(root, "etc", "ssh", "sshd_config.d", "10-gh-sks.conf"),
			LegacyLock: lockPath,
		},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Run: func(context.Context, string, ...string) error { return nil },
	}
	err = in.Uninstall(context.Background())
	if !errors.Is(err, ErrLegacyLocked) {
		t.Fatalf("Uninstall() err = %v, want ErrLegacyLocked", err)
	}
	if _, statErr := os.Stat(lockPath); statErr != nil {
		t.Errorf("LegacyLock was removed while held during Uninstall: %v", statErr)
	}
	if _, statErr := os.Stat(binPath); statErr != nil {
		t.Errorf("Binary was removed despite legacy cleanup failure: %v", statErr)
	}
	if _, statErr := os.Stat(cfgDir); statErr != nil {
		t.Errorf("ConfigDir was removed despite legacy cleanup failure: %v", statErr)
	}
}

func TestEnsureConfigReadableMakes0600ReadableByServiceUser(t *testing.T) {
	root := t.TempDir()
	cfgPath := filepath.Join(root, "github_authorized_users")
	const wantBody = "alice octocat\n"
	if err := os.WriteFile(cfgPath, []byte(wantBody), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cfgPath, 0o600); err != nil {
		t.Fatal(err)
	}

	f, err := os.OpenFile(cfgPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	st := fi.Sys().(*syscall.Stat_t)
	svcUID := int(st.Uid) + 100
	svcGID := int(st.Gid) + 100

	var chownCalled bool
	var gotUID, gotGID int
	stubChown := func(_ *os.File, uid, gid int) error {
		chownCalled = true
		gotUID, gotGID = uid, gid
		return nil
	}

	in := &Installer{Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if err := in.ensureConfigReadable(f, svcUID, svcGID, stubChown); err != nil {
		t.Fatalf("ensureConfigReadable() err = %v", err)
	}

	if !chownCalled {
		t.Fatal("expected chown to be called for unreadable 0600 config")
	}
	if gotUID != int(st.Uid) || gotGID != svcGID {
		t.Errorf("chown called with (%d, %d), want (%d, %d)", gotUID, gotGID, st.Uid, svcGID)
	}
	after, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if perm := after.Mode().Perm(); perm != 0o640 {
		t.Errorf("mode = %04o, want 0640", perm)
	}
	if got, _ := os.ReadFile(cfgPath); string(got) != wantBody {
		t.Errorf("config contents = %q, want %q", got, wantBody)
	}
}

func TestEnsureConfigReadablePreservesAlreadyReadableConfigs(t *testing.T) {
	in := &Installer{Log: slog.New(slog.NewTextHandler(io.Discard, nil))}

	tests := []struct {
		name    string
		mode    os.FileMode
		sameUID bool
		sameGID bool
	}{
		{"world-readable 0644", 0o644, false, false},
		{"group-readable 0640", 0o640, false, true},
		{"owner-readable 0600", 0o600, true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfgPath := filepath.Join(t.TempDir(), "github_authorized_users")
			if err := os.WriteFile(cfgPath, []byte("alice octocat\n"), tt.mode); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(cfgPath, tt.mode); err != nil {
				t.Fatal(err)
			}
			f, err := os.OpenFile(cfgPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()

			fi, err := f.Stat()
			if err != nil {
				t.Fatal(err)
			}
			st := fi.Sys().(*syscall.Stat_t)
			uid := int(st.Uid) + 100
			gid := int(st.Gid) + 100
			if tt.sameUID {
				uid = int(st.Uid)
			}
			if tt.sameGID {
				gid = int(st.Gid)
			}

			chownCalled := false
			stubChown := func(*os.File, int, int) error {
				chownCalled = true
				return nil
			}
			if err := in.ensureConfigReadable(f, uid, gid, stubChown); err != nil {
				t.Fatalf("ensureConfigReadable() err = %v", err)
			}
			if chownCalled {
				t.Error("chown was called for already-readable config")
			}
			after, err := os.Stat(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			if perm := after.Mode().Perm(); perm != tt.mode {
				t.Errorf("mode = %04o, want %04o", perm, tt.mode)
			}
		})
	}
}

func TestEnsureConfigRejectsSymlinkAndUpdatesGroupRead(t *testing.T) {
	root := t.TempDir()
	cfgDir := filepath.Join(root, "etc", "gh-sks")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Symlink at ConfigFile must be rejected without modifying the target.
	target := filepath.Join(root, "secret")
	if err := os.WriteFile(target, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, 0o600); err != nil {
		t.Fatal(err)
	}
	cfgLink := filepath.Join(cfgDir, "github_authorized_users")
	if err := os.Symlink(target, cfgLink); err != nil {
		t.Fatal(err)
	}
	in := &Installer{
		Paths: Paths{ConfigDir: cfgDir, ConfigFile: cfgLink},
		Log:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	if err := in.ensureConfig(os.Getuid()+100, os.Getgid()); err == nil {
		t.Fatal("ensureConfig() succeeded on symlink, want error")
	}
	if fi, err := os.Stat(target); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("symlink target mode changed or stat failed: fi=%v err=%v", fi, err)
	}

	// Regular 0600 config with matching gid gets group-read added (0640) and
	// keeps its existing contents.
	if err := os.Remove(cfgLink); err != nil {
		t.Fatal(err)
	}
	const wantBody = "bob defunkt\n"
	if err := os.WriteFile(cfgLink, []byte(wantBody), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cfgLink, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := in.ensureConfig(os.Getuid()+100, os.Getgid()); err != nil {
		t.Fatalf("ensureConfig() err = %v", err)
	}
	fi, err := os.Stat(cfgLink)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o640 {
		t.Errorf("mode = %04o, want 0640", perm)
	}
	if got, _ := os.ReadFile(cfgLink); string(got) != wantBody {
		t.Errorf("config contents = %q, want %q", got, wantBody)
	}

	// An existing settings file is repaired the same way.
	settings := filepath.Join(cfgDir, "gh-sks.conf")
	if err := os.WriteFile(settings, []byte("max_stale = 1h\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(settings, 0o600); err != nil {
		t.Fatal(err)
	}
	in.Paths.SettingsFile = settings
	if err := in.ensureConfig(os.Getuid()+100, os.Getgid()); err != nil {
		t.Fatalf("ensureConfig() with settings err = %v", err)
	}
	if fi, err := os.Stat(settings); err != nil || fi.Mode().Perm() != 0o640 {
		t.Errorf("settings mode = %v, %v; want 0640", fi, err)
	}
}

func TestReloadSSHD(t *testing.T) {
	newInst := func(activeUnit string) *Installer {
		return &Installer{
			Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
			Run: func(_ context.Context, _ string, args ...string) error {
				if len(args) >= 3 && args[0] == "is-active" && args[2] == activeUnit {
					return nil
				}
				if len(args) >= 2 && args[0] == "reload" && args[1] == activeUnit {
					return nil
				}
				return errors.New("inactive")
			},
		}
	}
	if !newInst("ssh.socket").reloadSSHD(context.Background()) {
		t.Error("reloadSSHD = false when ssh.socket is active, want true")
	}
	if newInst("").reloadSSHD(context.Background()) {
		t.Error("reloadSSHD = true when no sshd service or socket unit is active, want false")
	}
}
