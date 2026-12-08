// Package check validates a mapping file without applying it.
//
// It uses the same parser as sync, so a line check reports as an error is
// exactly a line sync skips as malformed.
package check

import (
	"fmt"
	"io"
	"os/user"
	"slices"
	"time"

	"github.com/BenDutton/gh-sks/internal/config"
)

// Severity says whether a problem makes sync ignore a line.
type Severity int

const (
	// Warning is a valid line that is probably not what was meant.
	Warning Severity = iota
	// Error is a line sync skips as malformed.
	Error
)

func (s Severity) String() string {
	if s == Error {
		return "error"
	}
	return "warning"
}

// Problem is one finding on one line.
type Problem struct {
	Line     int
	Severity Severity
	Message  string
}

// Format renders p as "<name>:<line>: <severity>: <message>".
func (p Problem) Format(name string) string {
	return fmt.Sprintf("%s:%d: %s: %s", name, p.Line, p.Severity, p.Message)
}

// PrivilegedGroups are the groups whose members get a privileged-account
// warning.
var PrivilegedGroups = []string{"sudo", "wheel"}

// Options configures a check.
type Options struct {
	// Now is compared with expirations. Defaults to time.Now.
	Now func() time.Time
	// Local enables checks against this machine's accounts: that the Linux
	// user exists and whether it is in a privileged group.
	Local bool
	// LookupUser and LookupGroup default to os/user. Tests replace them.
	LookupUser  func(name string) (*user.User, error)
	LookupGroup func(name string) (*user.Group, error)
}

// Result is the outcome of checking a file.
type Result struct {
	File     config.File
	Problems []Problem // sorted by line, errors before warnings on a line
}

// Errors reports whether any problem is an error.
func (r Result) Errors() bool {
	return slices.ContainsFunc(r.Problems, func(p Problem) bool { return p.Severity == Error })
}

// Run parses and checks the mapping file read from r. The error is only for
// failing to read r.
func Run(r io.Reader, opts Options) (Result, error) {
	f, err := config.Parse(r)
	if err != nil {
		return Result{}, err
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.LookupUser == nil {
		opts.LookupUser = user.Lookup
	}
	if opts.LookupGroup == nil {
		opts.LookupGroup = user.LookupGroup
	}

	var ps []Problem
	for _, bad := range f.Malformed {
		ps = append(ps, Problem{bad.Line, Error, bad.Err.Error()})
	}

	now := opts.Now()
	accounts := newAccounts(opts)
	type pair struct{ linux, gh string }
	firstLine := map[pair]int{}
	for i, m := range f.Mappings {
		line := f.Lines[i]
		warn := func(format string, args ...any) {
			ps = append(ps, Problem{line, Warning, fmt.Sprintf(format, args...)})
		}
		// GitHub usernames are already lowercased by the parser.
		p := pair{m.LinuxUser, m.GitHubUser}
		if first, dup := firstLine[p]; dup {
			warn("%s %s is already mapped on line %d", m.LinuxUser, m.GitHubUser, first)
		} else {
			firstLine[p] = line
		}
		if m.Expired(now) {
			warn("grant for %s %s expired at %s", m.LinuxUser, m.GitHubUser, config.FormatExpiry(m.Expires))
		}
		if m.LinuxUser == "root" {
			warn("maps %s to the root account", m.GitHubUser)
		}
		if !opts.Local {
			continue
		}
		acct := accounts.get(m.LinuxUser)
		switch {
		case acct.missing:
			warn("Linux user %q does not exist on this machine", m.LinuxUser)
		case acct.uid0 && m.LinuxUser != "root":
			warn("maps %s to %s, which has user ID 0", m.GitHubUser, m.LinuxUser)
		case acct.group != "":
			warn("maps %s to %s, a member of the privileged group %q", m.GitHubUser, m.LinuxUser, acct.group)
		}
	}

	slices.SortStableFunc(ps, func(a, b Problem) int {
		if a.Line != b.Line {
			return a.Line - b.Line
		}
		return int(b.Severity) - int(a.Severity)
	})
	return Result{File: f, Problems: ps}, nil
}

// groupIDs is (*user.User).GroupIds, replaceable in tests.
var groupIDs = (*user.User).GroupIds

type account struct {
	missing bool
	uid0    bool
	group   string // first privileged group the user belongs to
}

type accounts struct {
	opts  Options
	cache map[string]account
	gids  map[string]string // privileged group ID -> name
}

func newAccounts(opts Options) *accounts {
	return &accounts{opts: opts, cache: map[string]account{}}
}

func (a *accounts) privilegedGIDs() map[string]string {
	if a.gids == nil {
		a.gids = map[string]string{}
		for _, name := range PrivilegedGroups {
			if g, err := a.opts.LookupGroup(name); err == nil {
				a.gids[g.Gid] = name
			}
		}
	}
	return a.gids
}

func (a *accounts) get(name string) account {
	if acct, ok := a.cache[name]; ok {
		return acct
	}
	var acct account
	u, err := a.opts.LookupUser(name)
	if err != nil {
		// Any lookup failure, not only UnknownUserError, means sshd would
		// not be able to log anyone in as this user either.
		acct.missing = true
	} else {
		acct.uid0 = u.Uid == "0"
		gids, _ := groupIDs(u)
		priv := a.privilegedGIDs()
		// Report groups in PrivilegedGroups order for stable output.
		for _, name := range PrivilegedGroups {
			for _, gid := range gids {
				if priv[gid] == name {
					acct.group = name
					break
				}
			}
			if acct.group != "" {
				break
			}
		}
	}
	a.cache[name] = acct
	return acct
}
