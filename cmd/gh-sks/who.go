package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/BenDutton/gh-sks/internal/attribution"
	"github.com/BenDutton/gh-sks/internal/colour"
	"github.com/BenDutton/gh-sks/internal/keycache"
	"github.com/BenDutton/gh-sks/internal/keysync"
)

// errNoMatch makes who exit 1 without logging, after printing its own
// message to stderr.
var errNoMatch = errors.New("no match")

// readLockTimeout bounds how long who and logins wait for a sync or remove
// to finish committing before reading without the lock.
const readLockTimeout = 10 * time.Second

// index loads the cache and fingerprint history under a shared cache lock,
// so a sync committing at the same time cannot show a key's new owner
// before the history records when that owner got it. If the lock cannot be
// taken the index is still built, with a warning. The mapping file and
// settings are read under the same lock, and returned, so the index and the
// statuses shown judge cached keys as logins did at that moment.
func (a *app) index(ctx context.Context) (attribution.Index, policySnapshot, error) {
	if a.paths.CacheLock != "" {
		unlock, err := keysync.ReadLock(ctx, a.paths.CacheLock, readLockTimeout)
		switch {
		case err == nil:
			defer unlock()
		case ctx.Err() != nil:
			return nil, policySnapshot{}, ctx.Err()
		default:
			a.log.Warn("Reading keys without the cache lock; a sync in progress may make results inconsistent", "err", err)
		}
	}
	policies := a.policies()
	idx, err := attribution.NewIndex(a.cache(), a.paths.HistoryFile, policies.history(), policies.now)
	return idx, policies, err
}

// who looks up a key fingerprint, as sshd logs it, in the local cache and
// fingerprint history. It never contacts GitHub.
func (a *app) who(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return usageError("usage: gh-sks who <SHA256 fingerprint>")
	}
	fp, ok := attribution.NormalizeFingerprint(args[0])
	if !ok {
		return usageError(fmt.Sprintf("%q is not a SHA256 key fingerprint (for example SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8)", args[0]))
	}
	idx, policies, err := a.index(ctx)
	if err != nil {
		return err
	}
	// One line per Linux and GitHub user: the current grant if cached,
	// otherwise the most recent removed period (Lookup sorts these first).
	matches := slices.DeleteFunc(idx.Lookup(fp), func() func(attribution.Match) bool {
		seen := map[[2]string]bool{}
		return func(m attribution.Match) bool {
			k := [2]string{m.LinuxUser, m.GitHubUser}
			dup := seen[k]
			seen[k] = true
			return dup
		}
	}())
	if len(matches) == 0 {
		fmt.Fprintf(a.stderr, "%s no key managed by gh-sks has fingerprint %s\n", a.errPrefix(), fp)
		return errNoMatch
	}
	now := a.now()
	tw := tabwriter.NewWriter(a.stdout, 0, 0, 2, ' ', 0)
	c := a.out
	fmt.Fprintln(tw, header(c, "LINUX USER", "GITHUB USER", "STATUS"))
	for _, m := range matches {
		st := matchStatus(m, now, policies.login(m.LinuxUser))
		fmt.Fprintf(tw, "%s\t%s\t%s\n", c.Paint(colour.None, m.LinuxUser), c.Paint(colour.None, m.GitHubUser), c.Paint(matchStyle(st), st))
	}
	return tw.Flush()
}

// matchStatus describes m as of now. A cached key is only "active" if a
// login would accept it: policy (the same one 'gh-sks keys' applies) may
// withhold it because its mapping is gone or it is past max_stale.
func matchStatus(m attribution.Match, now time.Time, policy keycache.Policy) string {
	if m.Cached && (m.Expires.IsZero() || now.Before(m.Expires)) && policy != nil {
		limit, granted := policy(m.GitHubUser)
		switch {
		case !granted:
			return "not served (no current mapping)"
		case limit.Stale(m.Synced, now):
			return "not served (not synced since " + timeText(m.Synced) + ", max_stale " + limit.String() + ")"
		}
	}
	switch {
	case !m.Cached:
		return "removed (last synced " + timeText(m.LastSeen) + ")"
	case m.Damaged && (m.Expires.IsZero() || now.Before(m.Expires)):
		return "withheld (damaged cache; run 'sudo gh-sks sync')"
	case m.Withheld && (m.Expires.IsZero() || now.Before(m.Expires)):
		return "withheld (conflicting from= restrictions)"
	case m.Expires.IsZero():
		return "active"
	case !now.Before(m.Expires):
		return "expired " + timeText(m.Expires)
	default:
		return "active until " + timeText(m.Expires)
	}
}

// matchStyle colours a matchStatus result: green for keys that work now,
// yellow for keys held back, dim for keys no longer in use.
func matchStyle(status string) colour.Style {
	switch {
	case strings.HasPrefix(status, "active"):
		return colour.Green
	case strings.HasPrefix(status, "not served"), strings.HasPrefix(status, "withheld"):
		return colour.Yellow
	default:
		return colour.Dim
	}
}

func timeText(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// logins reads sshd's "Accepted publickey" messages from the journal and
// attributes each to the GitHub user whose key was used. Logging sshd's own
// success message, rather than AuthorizedKeysCommand calls, avoids counting
// key probes that never authenticate.
func (a *app) logins(ctx context.Context, args []string) error {
	const loginsUsage = usageError("usage: gh-sks logins [--since <time>]")
	fset := flag.NewFlagSet("logins", flag.ContinueOnError)
	fset.SetOutput(io.Discard)
	since := fset.String("since", "-24h", "")
	if err := fset.Parse(args); err != nil || fset.NArg() != 0 || strings.TrimSpace(*since) == "" {
		return loginsUsage
	}
	// Read the journal before the cache and history, so ownership changes
	// that preceded any login read here are already in the index.
	logins, err := attribution.ReadLogins(ctx, a.journal, *since)
	if err != nil {
		return err
	}
	if len(logins) == 0 {
		fmt.Fprintf(a.stdout, "No SSH public-key logins in the journal (--since %s).\n", *since)
		return nil
	}
	idx, _, err := a.index(ctx)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(a.stdout, 0, 0, 2, ' ', 0)
	c := a.out
	fmt.Fprintln(tw, header(c, "TIME", "LINUX USER", "GITHUB USER", "FROM"))
	for _, l := range logins {
		ts := "-"
		if !l.Time.IsZero() {
			ts = timeText(l.Time)
		}
		owner := loginOwner(idx, l)
		ownerStyle := colour.None
		if strings.Contains(owner, "(") || owner == "-" || owner == "unknown" {
			ownerStyle = colour.Yellow
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", c.Dim(ts), c.Paint(colour.None, l.LinuxUser), c.Paint(ownerStyle, owner), l.From)
	}
	return tw.Flush()
}

// loginOwner names the GitHub user(s) whose key was used for a login,
// judged by who held the key at the login's time. Owners mapped to the Linux
// user that logged in are preferred. A key that has since been removed is
// marked "(removed)", and "(uncertain)" is added when the login came after
// the last sync that saw the key, so it may already have been removed. A key
// still cached but no longer accepted (past max_stale, or its mapping gone)
// is marked "(not served)", as its owner is only known up to then. Keys
// gh-sks does not manage, or did not yet manage then, are "unknown".
func loginOwner(idx attribution.Index, l attribution.Login) string {
	matches, certain := idx.LookupAt(l.Fingerprint, l.LinuxUser, l.Time)
	var names []string
	seen := map[string]bool{}
	for _, m := range matches {
		// A cached match for a user sorts first and supersedes a history one.
		if seen[m.GitHubUser] {
			continue
		}
		seen[m.GitHubUser] = true
		var notes []string
		switch {
		case !m.Cached:
			notes = append(notes, "removed")
		case !m.Served:
			notes = append(notes, "not served")
		}
		if !certain {
			notes = append(notes, "uncertain")
		}
		name := m.GitHubUser
		if len(notes) > 0 {
			name += " (" + strings.Join(notes, ", ") + ")"
		}
		names = append(names, name)
	}
	if len(names) == 0 {
		return "unknown"
	}
	return strings.Join(names, ",")
}
