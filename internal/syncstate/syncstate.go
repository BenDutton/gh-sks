// Package syncstate records the outcome of each sync so 'gh-sks status' can
// report when keys were last fetched successfully. Timestamps are recorded
// when GitHub answers, not taken from cache file modification times, because
// a transient failure leaves the cache untouched.
package syncstate

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"

	"github.com/BenDutton/gh-sks/internal/atomicfile"
)

// Result describes the outcome of the most recent fetch for a GitHub user.
type Result string

const (
	// ResultOK means keys were fetched and at least one was found.
	ResultOK Result = "ok"
	// ResultNoKeys means GitHub answered but the user has no public keys.
	ResultNoKeys Result = "no_keys"
	// ResultNotFound means GitHub reported the user does not exist.
	ResultNotFound Result = "not_found"
	// ResultError means the fetch failed transiently; cached keys were kept.
	ResultError Result = "error"
)

// User is the fetch history of one GitHub user.
type User struct {
	Result      Result     `json:"result"`
	LastAttempt time.Time  `json:"last_attempt"`
	LastSuccess *time.Time `json:"last_success,omitempty"`
	Keys        int        `json:"keys"`
	Error       string     `json:"error,omitempty"`
}

// Run is the outcome of one complete sync.
type Run struct {
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished"`
	Errors   []string  `json:"errors,omitempty"`
}

// State is the content of the state file.
type State struct {
	Version           int              `json:"version"`
	LastRun           *Run             `json:"last_run,omitempty"`
	LastSuccessfulRun *time.Time       `json:"last_successful_run,omitempty"`
	Users             map[string]*User `json:"github_users"`
	// Withheld maps "<linux_user> <github_user>" to why the last sync did
	// not accept the keys it fetched for that mapping, such as a pinned
	// GitHub account that no longer holds the username.
	Withheld map[string]string `json:"withheld,omitempty"`
}

const currentVersion = 1

// MaxSize bounds the state file. Each GitHub user's history takes a few
// hundred bytes, so 8 MiB (tens of thousands of users) is only reached by a
// damaged or planted file.
const MaxSize = 8 << 20

// ErrTooLarge means the state file exceeds MaxSize.
var ErrTooLarge = errors.New("larger than 8 MiB")

// Load reads the state file. A missing file yields an empty state and
// fs.ErrNotExist so callers can tell "never synced" from a read failure.
func Load(path string) (*State, error) {
	st := &State{Version: currentVersion, Users: map[string]*User{}}
	data, err := readRegular(path)
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(data, st); err != nil {
		return &State{Version: currentVersion, Users: map[string]*User{}}, fmt.Errorf("parsing %s: %w", path, err)
	}
	if st.Users == nil {
		st.Users = map[string]*User{}
	}
	return st, nil
}

// LoadForUpdate is Load for a sync that is about to record new results: a
// missing file is not an error.
func LoadForUpdate(path string) (*State, error) {
	st, err := Load(path)
	if errors.Is(err, fs.ErrNotExist) {
		return st, nil
	}
	return st, err
}

// Save atomically writes the state file. uid and gid, when >= 0, are applied
// so the service account can keep updating a file written during a root sync.
func Save(path string, st *State, uid, gid int) error {
	st.Version = currentVersion
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	// Never write what Load would refuse.
	if len(data)+1 > MaxSize {
		return fmt.Errorf("%s: %d bytes of state: %w", path, len(data)+1, ErrTooLarge)
	}
	return atomicfile.Write(path, append(data, '\n'), 0o644, uid, gid, (*os.File).Chown)
}

// Record stores the outcome of a fetch for githubUser at time now. The last
// successful fetch time is carried over from the previous state when the
// fetch failed.
func (st *State) Record(githubUser string, now time.Time, result Result, keys int, fetchErr error) {
	prev := st.Users[githubUser]
	u := &User{Result: result, LastAttempt: now, Keys: keys}
	switch result {
	case ResultOK, ResultNoKeys:
		t := now
		u.LastSuccess = &t
	default:
		if prev != nil {
			u.LastSuccess = prev.LastSuccess
		}
	}
	if fetchErr != nil {
		u.Error = fetchErr.Error()
	}
	st.Users[githubUser] = u
}

// SetWithheld records why the keys fetched for a mapping were not accepted.
func (st *State) SetWithheld(linuxUser, githubUser, reason string) {
	if st.Withheld == nil {
		st.Withheld = map[string]string{}
	}
	st.Withheld[linuxUser+" "+githubUser] = reason
}

// WithheldReason returns why the last sync did not accept the keys fetched
// for a mapping, or "" if it accepted them.
func (st *State) WithheldReason(linuxUser, githubUser string) string {
	if st == nil {
		return ""
	}
	return st.Withheld[linuxUser+" "+githubUser]
}

// Retain drops users that are not in keep, so removed mappings do not linger.
func (st *State) Retain(keep map[string]bool) {
	for name := range st.Users {
		if !keep[name] {
			delete(st.Users, name)
		}
	}
}
