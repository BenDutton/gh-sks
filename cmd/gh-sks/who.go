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
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", ts, l.LinuxUser, loginOwner(idx.Lookup(l.Fingerprint), l.LinuxUser), l.From)
	}
	return tw.Flush()
}

// loginOwner names the GitHub user(s) behind a login. Owners mapped to the
// Linux user that logged in are preferred. A key that matches only through
// the fingerprint history is marked "(removed)". Keys gh-sks does not manage
// are "unknown".
func loginOwner(matches []attribution.Match, linuxUser string) string {
	same := slices.DeleteFunc(slices.Clone(matches), func(m attribution.Match) bool { return m.LinuxUser != linuxUser })
	if len(same) > 0 {
		matches = same
	}
	var names []string
	for _, m := range matches {
		name := m.GitHubUser
		if !m.Cached {
			name += " (removed)"
		}
		// A cached match for a user supersedes a history one.
		if slices.Contains(names, m.GitHubUser) || slices.Contains(names, name) {
			continue
		}
		names = append(names, name)
	}
	if len(names) == 0 {
		return "unknown"
	}
	return strings.Join(names, ",")
}
