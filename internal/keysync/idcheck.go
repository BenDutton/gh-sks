package keysync

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/BenDutton/gh-sks/internal/atomicfile"
	"github.com/BenDutton/gh-sks/internal/github"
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
}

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
	data, err := os.ReadFile(path)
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
	// Without it, a request is never made and only a result still within
	// the interval is reported.
	verify bool
	// force means a result within the interval is not enough: the fetched
	// keys differ from those last accepted for the pinned account.
	force bool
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
		switch {
		case !w.verify:
			if recent {
				out[name] = idStatus{rec: rec}
			}
		case recent && agrees && !w.force:
			out[name] = idStatus{rec: rec}
		default:
			queue = append(queue, name)
		}
	}
	slices.SortFunc(queue, func(a, b string) int {
		ra, ha := state[a]
		rb, hb := state[b]
		switch {
		case ha != hb:
			if !ha {
				return -1
			}
			return 1
		case !ra.Checked.Equal(rb.Checked):
			return ra.Checked.Compare(rb.Checked)
		}
		return strings.Compare(a, b)
	})

	var stopped error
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
			rec = idRecord{NotFound: true, Checked: now}
		case err != nil:
			stopped = err
			out[name] = idStatus{err: err}
			continue
		case res.NotModified:
			rec.Checked = now
		default:
			rec = idRecord{ID: res.ID, Checked: now, ETag: res.ETag}
		}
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
			if err != nil && !errors.Is(err, github.ErrNotFound) {
				stopped = err
				break
			}
			if err == nil {
				renamed[id] = u.Login
			}
		}
	}
	return out, renamed
}
