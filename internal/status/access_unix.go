//go:build unix

package status

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/BenDutton/gh-sks/internal/keycache"
	"github.com/BenDutton/gh-sks/internal/setup"
)

// leftoverKeys reports cached keys for a GitHub user whose last fetch
// returned none (no keys or not found): they still authorize logins.
func (r *Report) leftoverKeys(label string, cached int, consistent bool) {
	if consistent && cached > 0 {
		r.problem("%s: %d cached key(s) still authorize logins; run 'sudo gh-sks sync' to remove them", label, cached)
	}
}

const (
	permRead   = 0o4
	permSearch = 0o1 // execute on files, search on directories
)

// allows reports whether acct gets perm (permRead or permSearch) on fi,
// using the owner, group or other class the kernel would apply. The service
// account is never root, so uid 0 is not special-cased.
func (acct *Account) allows(fi os.FileInfo, perm os.FileMode) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return true
	}
	mode := fi.Mode().Perm()
	switch {
	case int(st.Uid) == acct.UID:
		return mode&(perm<<6) != 0
	case slices.Contains(acct.GIDs, int(st.Gid)):
		return mode&(perm<<3) != 0
	default:
		return mode&perm != 0
	}
}

// grantHint returns a command that gives acct perm on path. chmod o+x is
// no help when acct owns path or is in its group, since the kernel then
// checks only the owner or group bits, so the class acct actually falls in
// is named.
func (acct *Account) grantHint(path string, perm os.FileMode) string {
	letter := "x"
	if perm == permRead {
		letter = "r"
	}
	class := "o"
	if fi, err := os.Stat(path); err == nil {
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			switch {
			case int(st.Uid) == acct.UID:
				class = "u"
			case slices.Contains(acct.GIDs, int(st.Gid)):
				class = "g"
			}
		}
	}
	return fmt.Sprintf("sudo chmod %s+%s %s", class, letter, path)
}

// dirHint is grantHint, except for the directories 'gh-sks install' owns
// and resets to 0755: for those, reinstalling is the fix.
func (acct *Account) dirHint(p setup.Paths, dir string, perm os.FileMode) string {
	for _, managed := range []string{p.StateDir, p.CacheDir} {
		if managed == "" {
			continue
		}
		if real, err := filepath.EvalSymlinks(managed); err == nil && real == dir {
			return "sudo gh-sks install"
		}
	}
	return acct.grantHint(dir, perm)
}

// reach resolves path the way the kernel does when acct opens it: component
// by component, following symlinks, and requiring search permission on every
// directory it passes through, including those only reached via a symlink
// and the parents of the original path. It returns the final physical path,
// or the first directory acct cannot traverse. ok is false when the path
// cannot be resolved at all, which other checks report.
func (acct *Account) reach(path string) (final, blocked string, ok bool) {
	// Not filepath.Abs: it cleans "link/.." away lexically, but the kernel
	// follows link first and then takes ".." from the link's target.
	if !filepath.IsAbs(path) {
		wd, err := os.Getwd()
		if err != nil {
			return "", "", false
		}
		path = wd + "/" + path
	}
	todo := strings.Split(path, "/")
	cur := "/"
	for links := 0; len(todo) > 0; {
		c := todo[0]
		todo = todo[1:]
		if c == "" || c == "." {
			continue
		}
		// Looking up any name in cur, ".." included, needs search on it.
		fi, err := os.Stat(cur)
		if err != nil {
			return "", "", false
		}
		if !acct.allows(fi, permSearch) {
			return "", cur, true
		}
		if c == ".." {
			cur = filepath.Dir(cur) // cur is physical, so this is too
			continue
		}
		next := filepath.Join(cur, c)
		li, err := os.Lstat(next)
		if err != nil {
			return "", "", false
		}
		if li.Mode()&os.ModeSymlink == 0 {
			cur = next
			continue
		}
		if links++; links > 40 {
			return "", "", false
		}
		target, err := os.Readlink(next)
		if err != nil {
			return "", "", false
		}
		if filepath.IsAbs(target) {
			cur = "/"
		}
		todo = append(strings.Split(target, "/"), todo...)
	}
	return cur, "", true
}

// binaryAccessIssues checks that acct, the AuthorizedKeysCommandUser, can
// reach and execute the binary. sshd runs 'gh-sks keys' as that account, so
// a root-only binary (for example mode 0700) or a directory it cannot
// traverse anywhere along the path breaks every login.
func binaryAccessIssues(path string, acct *Account) []string {
	final, blocked, ok := acct.reach(path)
	switch {
	case !ok:
		return nil // reported by CheckBinaryPermissions
	case blocked != "":
		return []string{fmt.Sprintf("%s cannot traverse %s, so sshd cannot run %s as AuthorizedKeysCommandUser; run '%s'", acct.Name, blocked, path, acct.grantHint(blocked, permSearch))}
	}
	fi, err := os.Stat(final)
	if err != nil {
		return nil
	}
	if !acct.allows(fi, permSearch) {
		return []string{fmt.Sprintf("%s cannot execute %s, so sshd cannot run it as AuthorizedKeysCommandUser; run 'sudo chmod 0755 %s'", acct.Name, final, final)}
	}
	return nil
}

// checkCacheAccess checks that the service account can reach the cache
// directory and read every cached entry. Status usually runs as root, so its
// own successful reads prove nothing about what 'gh-sks keys' can read.
func (r *Report) checkCacheAccess(opts Options) {
	dir := opts.Paths.CacheDir
	if dir == "" {
		return
	}
	if _, err := os.Lstat(dir); err != nil {
		return // nothing cached yet, or reported when reading the cache
	}
	acct, err := opts.ServiceAccount()
	if err != nil {
		return // reported once by Check
	}
	final, blocked, ok := acct.reach(dir)
	if !ok {
		return
	}
	if blocked == "" {
		if fi, err := os.Stat(final); err == nil && !acct.allows(fi, permSearch) {
			blocked = final
		}
	}
	if blocked != "" {
		r.problem("%s cannot traverse %s, so 'gh-sks keys' cannot read any cached keys and gh-sks logins fail; run '%s'", acct.Name, blocked, acct.dirHint(opts.Paths, blocked, permSearch))
		return
	}
	// keycache opens the directory itself (O_RDONLY|O_DIRECTORY) before
	// reading an entry, so the account needs read as well as search on it.
	if fi, err := os.Stat(final); err == nil && !acct.allows(fi, permRead) {
		r.problem("%s cannot read the cache directory %s (mode %04o), so 'gh-sks keys' and gh-sks logins fail; run '%s'", acct.Name, final, fi.Mode().Perm(), acct.dirHint(opts.Paths, final, permRead))
		return
	}
	users, err := keycache.Cache{Dir: dir, UID: -1, GID: -1}.Users()
	if err != nil {
		return // reported by checkUnconfiguredCache
	}
	for _, name := range users {
		fi, err := os.Lstat(filepath.Join(final, name))
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		if !acct.allows(fi, permRead) {
			p := filepath.Join(dir, name)
			r.problem("%s cannot read cached keys for %s (mode %04o), so gh-sks logins as %s fail; run 'sudo chmod 0644 %s'", acct.Name, name, fi.Mode().Perm(), name, p)
		}
	}
}

// checkPolicyAccess checks that the service account can read the mapping
// file and settings. 'gh-sks keys' reads both as that account to decide
// which cached keys to serve; status usually runs as root, so what it reads
// itself may not be what logins apply. Without the mapping file, logins
// serve cached keys of removed or expired mappings under the global
// max_stale; without the settings, the built-in max_stale applies.
func (r *Report) checkPolicyAccess(opts Options) {
	acct, err := opts.ServiceAccount()
	if err != nil {
		return // reported once by Check
	}
	for _, f := range []struct{ path, effect string }{
		{opts.Paths.ConfigFile, "so 'gh-sks keys' cannot see which mappings exist: it serves cached keys of removed or expired mappings under the global max_stale"},
		{opts.Paths.SettingsFile, "so 'gh-sks keys' applies the built-in max_stale instead of the configured one"},
	} {
		if f.path == "" {
			continue
		}
		if _, err := os.Stat(f.path); err != nil {
			continue // missing: reported elsewhere, or optional
		}
		final, blocked, ok := acct.reach(f.path)
		switch {
		case !ok:
		case blocked != "":
			r.problem("%s cannot traverse %s, %s; run '%s'", acct.Name, blocked, f.effect, acct.grantHint(blocked, permSearch))
		default:
			if fi, err := os.Stat(final); err == nil && !acct.allows(fi, permRead) {
				r.problem("%s cannot read %s (mode %04o), %s; run 'sudo gh-sks install' or '%s'", acct.Name, f.path, fi.Mode().Perm(), f.effect, acct.grantHint(final, permRead))
			}
		}
	}
}
