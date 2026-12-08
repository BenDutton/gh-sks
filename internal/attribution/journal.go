package attribution

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Login is one successful public-key login parsed from sshd's log.
type Login struct {
	Time        time.Time
	LinuxUser   string
	From        string
	Port        int
	KeyType     string
	Fingerprint string
}

// acceptedRE matches sshd's successful public-key authentication message,
// e.g. "Accepted publickey for deploy from 203.0.113.7 port 51234 ssh2:
// ED25519 SHA256:abc...". Certificate logins append " ID ... CA ...".
var acceptedRE = regexp.MustCompile(`^Accepted publickey for (\S+) from (\S+) port (\d+) \S+: (\S+) (\S+)`)

// ParseAccepted parses an sshd "Accepted publickey" message. ok is false for
// any other message.
func ParseAccepted(msg string) (l Login, ok bool) {
	m := acceptedRE.FindStringSubmatch(strings.TrimSpace(msg))
	if m == nil {
		return Login{}, false
	}
	port, err := strconv.Atoi(m[3])
	if err != nil {
		return Login{}, false
	}
	return Login{LinuxUser: m[1], From: m[2], Port: port, KeyType: m[4], Fingerprint: m[5]}, true
}

// journalEntry holds the fields gh-sks reads from journalctl -o json.
// MESSAGE is a string, or an array of bytes when it is not valid UTF-8.
type journalEntry struct {
	Message  json.RawMessage `json:"MESSAGE"`
	Realtime string          `json:"__REALTIME_TIMESTAMP"`
}

func (e journalEntry) message() string {
	var s string
	if err := json.Unmarshal(e.Message, &s); err == nil {
		return s
	}
	var b []byte
	var ints []int
	if err := json.Unmarshal(e.Message, &ints); err == nil {
		for _, n := range ints {
			b = append(b, byte(n))
		}
	}
	return string(b)
}

// ParseJournal reads journalctl -o json output and returns the successful
// public-key logins in it, in journal order.
func ParseJournal(r io.Reader) ([]Login, error) {
	var out []Login
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		// Skip blank lines and informational text such as "-- No entries --".
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var e journalEntry
		if err := json.Unmarshal(line, &e); err != nil {
			return nil, fmt.Errorf("parsing journal entry: %w", err)
		}
		l, ok := ParseAccepted(e.message())
		if !ok {
			continue
		}
		if us, err := strconv.ParseInt(e.Realtime, 10, 64); err == nil {
			l.Time = time.UnixMicro(us).UTC()
		}
		out = append(out, l)
	}
	return out, sc.Err()
}

// ErrJournalUnreadable means journalctl ran but could not show system
// messages to the current user.
var ErrJournalUnreadable = errors.New("cannot read sshd messages from the system journal: run with sudo, or as a member of the adm or systemd-journal group")

// ErrNoJournalFiles means the system keeps no journal files, so sshd most
// likely logs only to syslog.
var ErrNoJournalFiles = errors.New("no systemd journal files found: if sshd logs only to syslog (such as /var/log/auth.log or /var/log/secure), pass the SHA256 fingerprint from its \"Accepted publickey\" line to 'gh-sks who'")

// ErrNoJournalctl means journalctl is not installed.
var ErrNoJournalctl = errors.New("journalctl not found: 'gh-sks logins' needs the systemd journal; to attribute a login from another log, pass its SHA256 fingerprint to 'gh-sks who'")

// RunFunc runs a command and returns its stdout and stderr.
type RunFunc func(ctx context.Context, name string, args ...string) (stdout, stderr []byte, err error)

func runCommand(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}

// JournalArgs returns the journalctl arguments for reading sshd messages
// since the given time (any value journalctl --since accepts). Matching by
// syslog identifier rather than unit works whether the unit is named ssh or
// sshd, with socket activation, and for OpenSSH 9.8+ where the per-session
// process logs as sshd-session.
func JournalArgs(since string) []string {
	return []string{"--no-pager", "--output=json", "--identifier=sshd", "--identifier=sshd-session", "--since=" + since}
}

// ReadLogins returns successful public-key logins from the systemd journal.
// run may be nil to execute journalctl directly.
func ReadLogins(ctx context.Context, run RunFunc, since string) ([]Login, error) {
	if run == nil {
		run = runCommand
	}
	stdout, stderr, err := run(ctx, "journalctl", JournalArgs(since)...)
	if errors.Is(err, exec.ErrNotFound) {
		return nil, ErrNoJournalctl
	}
	if err != nil {
		if msg := strings.TrimSpace(string(stderr)); msg != "" {
			return nil, fmt.Errorf("journalctl: %s", msg)
		}
		return nil, fmt.Errorf("journalctl: %w", err)
	}
	// journalctl exits 0 when it cannot read system journal files and only
	// prints a hint, which would otherwise look like "no logins".
	if s := string(stderr); strings.Contains(s, "insufficient permissions") ||
		strings.Contains(s, "not seeing messages from other users") {
		return nil, ErrJournalUnreadable
	}
	if strings.Contains(string(stderr), "No journal files were found") {
		return nil, ErrNoJournalFiles
	}
	return ParseJournal(bytes.NewReader(stdout))
}
