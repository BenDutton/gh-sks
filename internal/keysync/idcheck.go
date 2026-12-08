package keysync

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"slices"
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

// checkIDs confirms which account holds each GitHub username in pins. A
// username whose last successful check is younger than interval is not
// requested again. Once GitHub reports a rate limit, the remaining
// usernames are not requested in this run. state is updated in place and
// entries for usernames not in pins are removed from it.
//
// renamed maps pinned IDs whose username no longer belongs to them to the
// account's current username, when this run's check found that out.
func checkIDs(ctx context.Context, c IDChecker, pins map[string][]int64, state map[string]idRecord, now time.Time, interval time.Duration, log *slog.Logger) (statuses map[string]idStatus, renamed map[int64]string) {
	for name := range state {
		if _, ok := pins[name]; !ok {
			delete(state, name)
		}
	}
	out := make(map[string]idStatus, len(pins))
	var limited bool
	for _, name := range slices.Sorted(maps.Keys(pins)) {
		rec, have := state[name]
		age := now.Sub(rec.Checked)
		if have && age >= 0 && age < interval {
			out[name] = idStatus{rec: rec}
			continue
		}
		switch {
		case c == nil:
			out[name] = idStatus{err: errors.New("no GitHub API client configured")}
			continue
		case limited:
			out[name] = idStatus{err: github.ErrRateLimited}
			continue
		}
		etag := ""
		if have && !rec.NotFound && rec.ID != 0 {
			etag = rec.ETag
		}
		res, err := c.LookupUser(ctx, name, etag)
		switch {
		case errors.Is(err, github.ErrNotFound):
			rec = idRecord{NotFound: true, Checked: now}
		case err != nil:
			if errors.Is(err, github.ErrRateLimited) {
				limited = true
			}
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
	if limited {
		log.Warn("GitHub API rate limit reached; keeping the last verified state for GitHub users that could not be checked")
	}

	// Find the new name of a pinned account that was renamed. This runs at
	// most once per interval per username, when its check finds the pinned
	// account gone.
	renamed = map[int64]string{}
	for _, name := range slices.Sorted(maps.Keys(pins)) {
		st := out[name]
		if limited || c == nil || !st.fresh {
			continue
		}
		for _, id := range pins[name] {
			if id <= 0 || st.rec.ID == id {
				continue
			}
			u, err := c.UserByID(ctx, id)
			if errors.Is(err, github.ErrRateLimited) {
				limited = true
				break
			}
			if err == nil {
				renamed[id] = u.Login
			}
		}
	}
	return out, renamed
}
