// Package check validates a mapping file without applying it.
//
// It uses the same parser as sync, so a line check reports as an error is
// exactly a line sync skips as malformed.
package check

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/user"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/BenDutton/gh-sks/internal/config"
)

// Severity says whether a problem makes sync ignore a line.
type Severity int

const (
	// Warning is a valid line that is probably not what was meant.
	Warning Severity = iota
	// Error is a line sync skips as malformed, or a line that makes sync
	// drop its mapping's keys.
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

// Format renders p as "<name>:<line>: <severity>: <message>". Control and
// other non-printable characters, which a mapping file may contain in a
// Linux username, are escaped so they can't rewrite a terminal.
func (p Problem) Format(name string) string {
	return escape(fmt.Sprintf("%s:%d: %s: %s", name, p.Line, p.Severity, p.Message))
}

func escape(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == utf8.RuneError || unicode.IsPrint(r):
			b.WriteRune(r) // U+FFFD for invalid UTF-8, which is harmless
		case r < 0x100:
			fmt.Fprintf(&b, `\x%02x`, r)
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
	}
	return b.String()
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
	// LookupUser, LookupGroup and GroupIDs default to the system's account
	// services (see nss.go). LookupUser and LookupGroup must return
	// user.UnknownUserError and user.UnknownGroupError for a confirmed
	// missing account; any other error is reported as an incomplete check.
	// GroupIDs returns all the group IDs a user belongs to.
	LookupUser  func(name string) (*user.User, error)
	LookupGroup func(name string) (*user.Group, error)
	GroupIDs    func(u *user.User) ([]string, error)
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

// Run parses and checks the mapping file read from r. The error is for
// failing to read r, or for ctx ending before the check is done.
//
// Local checks may run getent and id, once per distinct Linux user.
func Run(ctx context.Context, r io.Reader, opts Options) (Result, error) {
	f, err := config.Parse(r)
	if err != nil {
		return Result{}, err
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.LookupUser == nil {
		opts.LookupUser = func(name string) (*user.User, error) { return nssLookupUser(ctx, name) }
	}
	if opts.LookupGroup == nil {
		opts.LookupGroup = func(name string) (*user.Group, error) { return nssLookupGroup(ctx, name) }
	}
	if opts.GroupIDs == nil {
		opts.GroupIDs = func(u *user.User) ([]string, error) { return nssGroupIDs(ctx, u) }
	}

	var ps []Problem
	for _, bad := range f.Malformed {
		ps = append(ps, Problem{bad.Line, Error, bad.Err.Error()})
	}

	now := opts.Now()
	accounts := newAccounts(opts)
	type pair struct{ linux, gh string }
	firstLine := map[pair]int{}
	type pinAt struct {
		id   int64
		line int
	}
	firstPin := map[pair]pinAt{}
	// The first unexpired line of each pair. Sync drops expired lines
	// before comparing restrictions, so only live lines can conflict.
	type liveGrant struct {
		line int
		from string
	}
	firstLive := map[pair]liveGrant{}
	for i, m := range f.Mappings {
		line := f.Lines[i]
		warn := func(format string, args ...any) {
			ps = append(ps, Problem{line, Warning, fmt.Sprintf(format, args...)})
		}
		// GitHub usernames are already lowercased by the parser.
		p := pair{m.LinuxUser, m.GitHubUser}
		live := !m.Expired(now)
		lg, haveLive := firstLive[p]
		first, dup := firstLine[p]
		switch {
		case !dup:
			firstLine[p] = line
		case live && haveLive && lg.from != m.From:
			// Sync withholds keys granted under different restrictions.
			warn("%s %s is already mapped on line %d with a different from= restriction; sync serves neither line's keys", m.LinuxUser, m.GitHubUser, lg.line)
		default:
			warn("%s %s is already mapped on line %d", m.LinuxUser, m.GitHubUser, first)
		}
		if live && !haveLive {
			firstLive[p] = liveGrant{line, m.From}
		}
		if m.Pinned() {
			// Sync grants nothing for a pair pinned to two accounts.
			if pin, ok := firstPin[p]; !ok {
				firstPin[p] = pinAt{m.ID, line}
			} else if pin.id != m.ID {
				ps = append(ps, Problem{line, Error, fmt.Sprintf(
					"%s %s is pinned to GitHub ID %d on line %d but to %d here; sync drops its keys until the pins agree",
					m.LinuxUser, m.GitHubUser, pin.id, pin.line, m.ID)})
			}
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
		// Lookups run getent and id, which can block on an account
		// service; stop as soon as the caller gives up.
		if err := ctx.Err(); err != nil {
			return Result{}, err
		}
		acct := accounts.get(m.LinuxUser)
		switch {
		case acct.missing:
			warn("Linux user %q does not exist on this machine", m.LinuxUser)
		case acct.lookupErr != nil:
			warn("could not look up Linux user %q: %v", m.LinuxUser, acct.lookupErr)
		case acct.uid0 && m.LinuxUser != "root":
			warn("maps %s to %s, which has user ID 0", m.GitHubUser, m.LinuxUser)
		case acct.group != "":
			warn("maps %s to %s, a member of the privileged group %q", m.GitHubUser, m.LinuxUser, acct.group)
		case acct.groupErr != nil:
			warn("could not check whether %s is in a privileged group: %v", m.LinuxUser, acct.groupErr)
		}
	}

	// A lookup killed by cancellation reads as a failed lookup; report the
	// cancellation instead of a result built from it.
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	slices.SortStableFunc(ps, func(a, b Problem) int {
		if a.Line != b.Line {
			return a.Line - b.Line
		}
		return int(b.Severity) - int(a.Severity)
	})
	return Result{File: f, Problems: ps}, nil
}

type account struct {
	missing   bool  // confirmed not to exist
	lookupErr error // the lookup failed for another reason
	uid0      bool
	group     string // first privileged group the user belongs to
	groupErr  error  // membership could not be fully determined
}

type accounts struct {
	opts      Options
	cache     map[string]account
	gids      map[string]string // privileged group ID -> name
	gidsErr   error
	gidsKnown bool
}

func newAccounts(opts Options) *accounts {
	return &accounts{opts: opts, cache: map[string]account{}}
}

func (a *accounts) privilegedGIDs() (map[string]string, error) {
	if !a.gidsKnown {
		a.gidsKnown = true
		a.gids = map[string]string{}
		var errs []error
		for _, name := range PrivilegedGroups {
			g, err := a.opts.LookupGroup(name)
			var unknown user.UnknownGroupError
			switch {
			case errors.As(err, &unknown):
				// The group doesn't exist here, so nobody is in it.
			case err != nil:
				errs = append(errs, fmt.Errorf("looking up group %q: %w", name, err))
			default:
				a.gids[g.Gid] = name
			}
		}
		a.gidsErr = joinErrs(errs...)
	}
	return a.gids, a.gidsErr
}

func (a *accounts) get(name string) account {
	if acct, ok := a.cache[name]; ok {
		return acct
	}
	var acct account
	u, err := a.opts.LookupUser(name)
	var unknown user.UnknownUserError
	switch {
	case errors.As(err, &unknown):
		acct.missing = true
	case err != nil:
		acct.lookupErr = err
	default:
		acct.uid0 = u.Uid == "0"
		priv, privErr := a.privilegedGIDs()
		// The primary group counts even if listing the others fails.
		gids, gidsErr := a.opts.GroupIDs(u)
		gids = append([]string{u.Gid}, gids...)
		// Report groups in PrivilegedGroups order for stable output.
		for _, g := range PrivilegedGroups {
			if slices.ContainsFunc(gids, func(gid string) bool { return priv[gid] == g }) {
				acct.group = g
				break
			}
		}
		if gidsErr != nil {
			gidsErr = fmt.Errorf("listing groups: %w", gidsErr)
		}
		acct.groupErr = joinErrs(privErr, gidsErr)
	}
	a.cache[name] = acct
	return acct
}

// joinErrs joins the non-nil errors on one line, since each problem is
// printed as a single line.
func joinErrs(errs ...error) error {
	var msgs []string
	for _, err := range errs {
		if err != nil {
			msgs = append(msgs, err.Error())
		}
	}
	if len(msgs) == 0 {
		return nil
	}
	return errors.New(strings.Join(msgs, "; "))
}
