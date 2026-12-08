// Package config reads and edits the gh-sks mapping file.
//
// The file contains one "<linux_user> <github_username>" mapping per line.
// Blank lines and lines starting with # are ignored.
package config

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"

	"github.com/BenDutton/gh-sks/internal/atomicfile"
)

// Mapping grants a GitHub user's public keys access to a Linux account.
type Mapping struct {
	LinuxUser  string
	GitHubUser string
}

func (m Mapping) String() string { return m.LinuxUser + " " + m.GitHubUser }

// Equal reports whether two mappings refer to the same pair. Linux usernames
// are case-sensitive; GitHub usernames are not.
func (m Mapping) Equal(o Mapping) bool {
	return m.LinuxUser == o.LinuxUser && strings.EqualFold(m.GitHubUser, o.GitHubUser)
}

// File is the parsed content of a mapping file.
type File struct {
	Mappings  []Mapping
	Malformed []string
}

var githubUserRE = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$`)

// NewMapping validates and normalises a mapping. GitHub usernames are
// lowercased because GitHub treats them case-insensitively.
func NewMapping(linuxUser, githubUser string) (Mapping, error) {
	linuxUser = strings.TrimSpace(linuxUser)
	githubUser = strings.TrimSpace(githubUser)
	if linuxUser == "" || strings.HasPrefix(linuxUser, ".") ||
		strings.ContainsAny(linuxUser, "/:\x00") ||
		strings.IndexFunc(linuxUser, unicode.IsSpace) >= 0 {
		return Mapping{}, fmt.Errorf("invalid linux username %q", linuxUser)
	}
	if !githubUserRE.MatchString(githubUser) {
		return Mapping{}, fmt.Errorf("invalid github username %q", githubUser)
	}
	return Mapping{LinuxUser: linuxUser, GitHubUser: strings.ToLower(githubUser)}, nil
}

func parseLine(line string) (m Mapping, skip bool, err error) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return Mapping{}, true, nil
	}
	fields := strings.Fields(trimmed)
	if len(fields) != 2 {
		return Mapping{}, false, fmt.Errorf("expected 2 fields, got %d", len(fields))
	}
	m, err = NewMapping(fields[0], fields[1])
	return m, false, err
}

// Parse reads mappings from r.
func Parse(r io.Reader) (File, error) {
	var f File
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		m, skip, err := parseLine(line)
		switch {
		case skip:
		case err != nil:
			f.Malformed = append(f.Malformed, line)
		default:
			f.Mappings = append(f.Mappings, m)
		}
	}
	return f, sc.Err()
}

// Load reads and parses the mapping file at path.
func Load(path string) (File, error) {
	fh, err := os.Open(path)
	if err != nil {
		return File{}, err
	}
	defer fh.Close()
	return Parse(fh)
}

// Add appends m to the file at path, creating it if needed. It returns false
// if an equivalent mapping already exists.
func Add(path string, m Mapping) (bool, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return false, err
	}
	unlock, err := lockConfig(path)
	if err != nil {
		return false, err
	}
	defer unlock()

	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	f, err := Parse(bytes.NewReader(data))
	if err != nil {
		return false, err
	}
	for _, existing := range f.Mappings {
		if existing.Equal(m) {
			return false, nil
		}
	}
	if len(data) > 0 && data[len(data)-1] != '\n' {
		data = append(data, '\n')
	}
	data = append(data, m.String()+"\n"...)
	return true, writePreservingMeta(path, data)
}

// Remove deletes every line matching m from the file at path, preserving
// comments and other lines. It returns false if no matching line was found.
func Remove(path string, m Mapping) (bool, error) {
	if _, err := os.Stat(path); err != nil {
		return false, err
	}
	unlock, err := lockConfig(path)
	if err != nil {
		return false, err
	}
	defer unlock()

	data, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	var out bytes.Buffer
	removed := false
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := sc.Text()
		if existing, skip, err := parseLine(line); !skip && err == nil && existing.Equal(m) {
			removed = true
			continue
		}
		out.WriteString(line)
		out.WriteByte('\n')
	}
	if err := sc.Err(); err != nil {
		return false, err
	}
	if !removed {
		return false, nil
	}
	return true, writePreservingMeta(path, out.Bytes())
}

func writePreservingMeta(path string, data []byte) error {
	perm := os.FileMode(0o644)
	uid, gid := -1, -1
	var chown atomicfile.ChownFunc
	if fi, err := os.Stat(path); err == nil {
		perm = fi.Mode().Perm()
		uid, gid = fileOwner(fi)
		if uid >= 0 && gid >= 0 {
			chown = (*os.File).Chown
		}
	}
	return atomicfile.Write(path, data, perm, uid, gid, chown)
}
