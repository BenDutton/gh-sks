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
)

// errNoMatch makes who exit 1 without logging, after printing its own
// message to stderr.
var errNoMatch = errors.New("no match")

func (a *app) index() (attribution.Index, error) {
	return attribution.NewIndex(a.cache(), a.paths.HistoryFile)
}

// who looks up a key fingerprint, as sshd logs it, in the local cache and
// fingerprint history. It never contacts GitHub.
func (a *app) who(args []string) error {
	if len(args) != 1 {
		return usageError("usage: gh-sks who <SHA256 fingerprint>")
	}
	fp, ok := attribution.NormalizeFingerprint(args[0])
	if !ok {
		return usageError(fmt.Sprintf("%q is not a SHA256 key fingerprint (for example SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8)", args[0]))
	}
	idx, err := a.index()
	if err != nil {
		return err
	}
	matches := idx.Lookup(fp)
	if len(matches) == 0 {
		fmt.Fprintf(a.stderr, "gh-sks: no key managed by gh-sks has fingerprint %s\n", fp)
		return errNoMatch
	}
	now := a.now()
	tw := tabwriter.NewWriter(a.stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "LINUX USER\tGITHUB USER\tSTATUS")
	for _, m := range matches {
		fmt.Fprintf(tw, "%s\t%s\t%s\n", m.LinuxUser, m.GitHubUser, matchStatus(m, now))
	}
	return tw.Flush()
}

func matchStatus(m attribution.Match, now time.Time) string {
	switch {
	case !m.Cached:
		return "removed (last synced " + timeText(m.LastSeen) + ")"
	case m.Expires.IsZero():
		return "active"
	case !now.Before(m.Expires):
		return "expired " + timeText(m.Expires)
	default:
		return "active until " + timeText(m.Expires)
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
	idx, err := a.index()
	if err != nil {
		return err
	}
	logins, err := attribution.ReadLogins(ctx, a.journal, *since)
	if err != nil {
		return err
	}
	if len(logins) == 0 {
		fmt.Fprintf(a.stdout, "No SSH public-key logins in the journal (--since %s).\n", *since)
		return nil
	}
	tw := tabwriter.NewWriter(a.stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "TIME\tLINUX USER\tGITHUB USER\tFROM")
	for _, l := range logins {
		ts := "-"
		if !l.Time.IsZero() {
			ts = timeText(l.Time)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", ts, l.LinuxUser, loginOwner(idx, l), l.From)
	}
	return tw.Flush()
}

// loginOwner names the GitHub user(s) whose key was used for a login,
// judged by who held the key at the login's time. Owners mapped to the Linux
// user that logged in are preferred. A key that has since been removed is
// marked "(removed)", and "(uncertain)" is added when the login came after
// the last sync that saw the key, so it may already have been removed. Keys
// gh-sks does not manage, or did not yet manage then, are "unknown".
func loginOwner(idx attribution.Index, l attribution.Login) string {
	matches, certain := idx.LookupAt(l.Fingerprint, l.Time)
	same := slices.DeleteFunc(slices.Clone(matches), func(m attribution.Match) bool { return m.LinuxUser != l.LinuxUser })
	if len(same) > 0 {
		matches = same
	}
	var names []string
	seen := map[string]bool{}
	for _, m := range matches {
		// A cached match for a user sorts first and supersedes a history one.
		if seen[m.GitHubUser] {
			continue
		}
		seen[m.GitHubUser] = true
		var notes []string
		if !m.Cached {
			notes = append(notes, "removed")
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
