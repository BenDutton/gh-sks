//go:build unix

// Package legacy removes keys written by the Bash version of gh-sks, which
// stored them in a marked block inside each user's authorized_keys file.
package legacy

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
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

// StripAll removes managed blocks from every regular file matching globs,
// preserving each file's mode and ownership.
func StripAll(globs []string, log *slog.Logger) error {
	var paths []string
	for _, g := range globs {
		m, _ := filepath.Glob(g)
		paths = append(paths, m...)
	}
	slices.Sort(paths)

	var errs []error
	for _, path := range slices.Compact(paths) {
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
		if err := atomicfile.Write(path, []byte(Strip(string(data))), fi.Mode().Perm(), uid, gid, os.Chown); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", path, err))
			continue
		}
		log.Info("removed legacy managed keys", "path", path)
	}
	return errors.Join(errs...)
}
