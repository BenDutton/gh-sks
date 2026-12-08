//go:build unix

// Package legacy removes keys written by the Bash version of gh-sks, which
// stored them in a marked block inside each user's authorized_keys file.
package legacy

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/BenDutton/gh-sks/internal/atomicfile"
)

const (
	MarkerBegin = "# --- BEGIN gh-sks managed keys ---"
	MarkerEnd   = "# --- END gh-sks managed keys ---"
)

// DefaultGlobs lists the authorized_keys files the Bash version managed.
var DefaultGlobs = []string{"/home/*/.ssh/authorized_keys", "/root/.ssh/authorized_keys"}

// HasBlock reports whether content contains a managed block.
func HasBlock(content string) bool {
	return strings.Contains(content, MarkerBegin)
}

// Strip removes every managed block (an unterminated block runs to EOF) and
// any trailing blank lines. Non-empty results end with a newline.
func Strip(content string) string {
	lines := strings.Split(content, "\n")
	kept := make([]string, 0, len(lines))
	inBlock := false
	for _, line := range lines {
		switch {
		case inBlock:
			if strings.Contains(line, MarkerEnd) {
				inBlock = false
			}
		case strings.Contains(line, MarkerBegin):
			inBlock = true
		default:
			kept = append(kept, line)
		}
	}
	for len(kept) > 0 && strings.TrimRight(kept[len(kept)-1], "\r") == "" {
		kept = kept[:len(kept)-1]
	}
	if len(kept) == 0 {
		return ""
	}
	return strings.Join(kept, "\n") + "\n"
}

// ExpandGlobs expands shell glob patterns into matching file paths.
func ExpandGlobs(globs []string) []string {
	var paths []string
	for _, g := range globs {
		m, _ := filepath.Glob(g)
		paths = append(paths, m...)
	}
	return paths
}

// ParsePasswdAuthorizedKeys parses passwd-formatted lines and returns each
// account's <home>/.ssh/authorized_keys path.
func ParsePasswdAuthorizedKeys(r io.Reader) []string {
	var paths []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 6 {
			continue
		}
		home := filepath.Clean(fields[5])
		if !filepath.IsAbs(home) || home == "/" || home == "/nonexistent" || home == "/dev/null" {
			continue
		}
		paths = append(paths, filepath.Join(home, ".ssh", "authorized_keys"))
	}
	slices.Sort(paths)
	return slices.Compact(paths)
}

// PasswdAuthorizedKeys discovers <home>/.ssh/authorized_keys paths from user
// accounts. When passwdFile is "/etc/passwd", it prefers "getent passwd" so
// NSS/LDAP accounts are included, falling back to reading passwdFile directly.
func PasswdAuthorizedKeys(passwdFile string) []string {
	if passwdFile == "" {
		return nil
	}
	if passwdFile == "/etc/passwd" {
		if out, err := exec.Command("getent", "passwd").Output(); err == nil {
			return ParsePasswdAuthorizedKeys(bytes.NewReader(out))
		}
	}
	f, err := os.Open(passwdFile)
	if err != nil {
		return nil
	}
	defer f.Close()
	return ParsePasswdAuthorizedKeys(f)
}

// StripAll removes managed blocks from every regular file matching globs,
// preserving each file's mode and ownership.
func StripAll(globs []string, log *slog.Logger) error {
	return StripPaths(ExpandGlobs(globs), log)
}

// StripPaths removes managed blocks from each regular file in paths,
// preserving each file's mode and ownership.
func StripPaths(paths []string, log *slog.Logger) error {
	sorted := slices.Clone(paths)
	slices.Sort(sorted)

	var errs []error
	for _, path := range slices.Compact(sorted) {
		fi, err := os.Lstat(path)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil || !HasBlock(string(data)) {
			continue
		}
		uid, gid := -1, -1
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			uid, gid = int(st.Uid), int(st.Gid)
		}
		if err := atomicfile.Write(path, []byte(Strip(string(data))), fi.Mode().Perm(), uid, gid, (*os.File).Chown); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", path, err))
			continue
		}
		log.Info("Removed legacy managed keys", "path", path)
	}
	return errors.Join(errs...)
}
