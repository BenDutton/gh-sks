package keysync

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/BenDutton/gh-sks/internal/atomicfile"
	"github.com/BenDutton/gh-sks/internal/github"
	"github.com/BenDutton/gh-sks/internal/keycache"
)

// DefaultIDCheckInterval is how long a successful GitHub user ID check is
// trusted before sync checks again. Unauthenticated GitHub API requests are
// limited to 60 an hour per IP address, and each pinned GitHub user costs at
// most one request per interval.
const DefaultIDCheckInterval = time.Hour

// IDChecker looks up GitHub accounts through the GitHub API.
// *github.Client implements it.
type IDChecker interface {
	LookupUser(ctx context.Context, name, etag string) (github.UserLookup, error)
	UserByID(ctx context.Context, id int64) (github.User, error)
}

// errIDMismatch marks a pinned mapping whose GitHub username now belongs to
// a different account, or whose pinned ID is ambiguous. Its keys are dropped.
var errIDMismatch = errors.New("github user id mismatch")

// idRecord is the last successful ID check of a GitHub username.
type idRecord struct {
	// ID is the account that held the username, or 0 if none did.
	ID       int64     `json:"id,omitempty"`
	NotFound bool      `json:"not_found,omitempty"`
	Checked  time.Time `json:"checked"`
	ETag     string    `json:"etag,omitempty"`
	// Pins are the IDs the username was pinned to when it was checked. A
	// recent result that rejects the same pins is reused; a changed pin
	// (an explicit repin) is checked again at once.
	Pins []int64 `json:"pins,omitempty"`
	// Tried is the last failed attempt to check the username. It never
	// counts as a check; it only moves the username back in the queue, so
	// a few names that keep failing cannot starve the others.
	Tried time.Time `json:"tried,omitempty"`
}

// maxIDStateSize bounds the ID state file, which lives in the
// service-writable state directory.
const maxIDStateSize = 4 << 20

type idStateFile struct {
	Users map[string]idRecord `json:"users"`
}

// idStatus is the outcome of checking one GitHub username.
type idStatus struct {
	rec idRecord
	// err is non-nil when no check within the interval succeeded. The
	// username's ownership is then unknown: newly fetched keys are not
	// accepted, but cached ones are kept.
	err error
	// fresh means rec was updated by a request in this run.
	fresh bool
}

func loadIDState(path string, log *slog.Logger) map[string]idRecord {
	users := map[string]idRecord{}
	if path == "" {
		return users
	}
	data, err := readIDState(path)
	if errors.Is(err, fs.ErrNotExist) {
		return users
	}
	var st idStateFile
	if err == nil {
		err = json.Unmarshal(data, &st)
	}
	if err != nil {
		// Losing the state only forces fresh checks, so carry on.
		log.Warn("Ignoring unreadable GitHub user ID state; IDs will be checked again", "path", path, "err", err)
		return users
	}
	for name, rec := range st.Users {
		users[name] = rec
	}
	return users
}

// readIDState reads the state file like a cache entry: a planted symlink
// or FIFO is refused instead of followed or blocked on (sync holds its
// lock meanwhile), and an oversized file is refused instead of read.
func readIDState(path string) ([]byte, error) {
	f, err := keycache.OpenRegular(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxIDStateSize+1))
	if err == nil && len(data) > maxIDStateSize {
		err = fmt.Errorf("%s is larger than %d bytes", path, maxIDStateSize)
	}
	return data, err
}

func saveIDState(path string, users map[string]idRecord, uid, gid int) error {
	data, err := json.MarshalIndent(idStateFile{Users: users}, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(path, append(data, '\n'), 0o644, uid, gid, (*os.File).Chown)
}

// idWant says what a sync needs to know about one pinned GitHub username.
type idWant struct {
	pins []int64
	// verify means the run has newly fetched keys that depend on the check.
	// Without it, the username is still checked once the last result is
	// older than the interval, so renames and takeovers without keys are
	// noticed.
	verify bool
	// forced lists the pins whose fetched keys differ from those last
	// accepted for them. A result within the interval that names one of
	// them is not enough, as it would authorize the changed keys; one that
	// names another account only rejects, so it can be reused.
	// keys differ from those last accepted for the pinned account.
	forced []int64
}

// checkIDs confirms which account holds each GitHub username in want. A
// username whose last successful check is younger than interval, agrees
// with its pins and is not forced is not requested again. Usernames never
// checked come first, then the oldest checks, so a limited quota rotates
// across runs. The first rate limit or transport failure ends the requests
// for this run, so an API outage cannot stall the sync. state is updated in
// place and entries for usernames not in want are removed from it.
//
// renamed maps pinned IDs whose username no longer belongs to them to the
// account's current username, when this run's check found that out.
func checkIDs(ctx context.Context, c IDChecker, want map[string]idWant, state map[string]idRecord, now time.Time, interval time.Duration, log *slog.Logger) (statuses map[string]idStatus, renamed map[int64]string) {
	for name := range state {
		if _, ok := want[name]; !ok {
			delete(state, name)
		}
	}
	out := make(map[string]idStatus, len(want))
	var queue []string
	for name, w := range want {
		rec, have := state[name]
		age := now.Sub(rec.Checked)
		recent := have && age >= 0 && age < interval
		agrees := have && !rec.NotFound && !slices.ContainsFunc(w.pins, func(id int64) bool { return id != rec.ID })
		samePins := have && slices.Equal(sortedIDs(rec.Pins), sortedIDs(w.pins))
		switch {
		case recent && !w.verify && (agrees || samePins):
			// No new keys depend on this check. A record made for other
			// pins (the mapping was re-pinned since) is checked again, so
			// an old result is not reported against the new pin.
			out[name] = idStatus{rec: rec}
		case recent && agrees && !slices.Contains(w.forced, rec.ID):
			out[name] = idStatus{rec: rec}
		case recent && !agrees && samePins && !slices.Contains(w.forced, rec.ID):
			// Rejecting keys needs no fresh confirmation, so a recent
			// rejection of the same pins is reused rather than spending
			// quota on every sync. When the record matches one of several
			// pins, changed keys would be accepted for that pin, so they
			// still need a fresh check.
			out[name] = idStatus{rec: rec}
		default:
			queue = append(queue, name)
		}
	}
	// The last attempt, successful or not, orders the queue; a username
	// never attempted has the zero time and goes first.
	lastAttempt := func(name string) time.Time {
		rec := state[name]
		if rec.Tried.After(rec.Checked) {
			return rec.Tried
		}
		return rec.Checked
	}
	slices.SortFunc(queue, func(a, b string) int {
		if c := lastAttempt(a).Compare(lastAttempt(b)); c != 0 {
			return c
		}
		return strings.Compare(a, b)
	})

	// A rate limit or a transport failure affects every request, so it ends
	// the checks for this run. A bad response for one username does not,
	// unless several in a row suggest the API itself is failing.
	var stopped error
	failures := 0
	for _, name := range queue {
		switch {
		case c == nil:
			out[name] = idStatus{err: errors.New("no GitHub API client configured")}
			continue
		case stopped != nil:
			out[name] = idStatus{err: fmt.Errorf("not checked after an earlier failure: %w", stopped)}
			continue
		}
		rec, have := state[name]
		etag := ""
		if have && !rec.NotFound && rec.ID != 0 {
			etag = rec.ETag
		}
		res, err := c.LookupUser(ctx, name, etag)
		switch {
		case errors.Is(err, github.ErrNotFound):
			failures = 0
			rec = idRecord{NotFound: true, Checked: now}
		case err != nil:
			failures++
			if sharedFailure(err) || failures >= maxResponseFailures {
				stopped = err
			}
			// A rate limit or network failure says nothing about this
			// username, so it keeps its place in the queue.
			if !sharedFailure(err) {
				rec.Tried = now
				state[name] = rec
			}
			out[name] = idStatus{err: err}
			continue
		case res.NotModified:
			failures = 0
			rec.Checked = now
		default:
			failures = 0
			rec = idRecord{ID: res.ID, Checked: now, ETag: res.ETag}
		}
		rec.Pins = sortedIDs(want[name].pins)
		state[name] = rec
		out[name] = idStatus{rec: rec, fresh: true}
	}
	switch {
	case errors.Is(stopped, github.ErrRateLimited):
		log.Warn("GitHub API rate limit reached; remaining GitHub user ID checks wait for a later sync")
	case stopped != nil:
		log.Warn("GitHub API request failed; remaining GitHub user ID checks wait for a later sync", "err", stopped)
	}

	// Find the new name of a pinned account that was renamed. This runs
	// only when this run's check finds the pinned account gone.
	renamed = map[int64]string{}
	for _, name := range slices.Sorted(maps.Keys(want)) {
		st := out[name]
		if stopped != nil || c == nil || !st.fresh {
			continue
		}
		for _, id := range want[name].pins {
			if st.rec.ID == id {
				continue
			}
			u, err := c.UserByID(ctx, id)
			switch {
			case err == nil:
				failures = 0
				renamed[id] = u.Login
			case errors.Is(err, github.ErrNotFound):
				failures = 0
			default:
				failures++
				log.Warn("Could not look up the current name of a pinned GitHub account; no rename hint for it this sync",
					"github_user", name, "github_id", id, "err", err)
				if sharedFailure(err) || failures >= maxResponseFailures {
					stopped = err
					log.Warn("Stopping rename lookups for this sync after a failure", "err", err)
				}
			}
			if stopped != nil {
				break
			}
		}
	}
	return out, renamed
}

// maxResponseFailures is how many failed responses in a row end the ID
// checks of a run even when each failure looks specific to its username.
const maxResponseFailures = 3

func sharedFailure(err error) bool { return github.SharedFailure(err) }

func sortedIDs(ids []int64) []int64 {
	out := slices.Clone(ids)
	slices.Sort(out)
	return slices.Compact(out)
}
