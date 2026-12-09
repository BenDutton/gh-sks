package status

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/binary"
	"strings"
)

// keyFields is the number of length-prefixed fields (the type name
// included) in the wire encoding of each public key type sshd accepts, per
// RFC 4253, RFC 5656 and OpenSSH's PROTOCOL.u2f.
var keyFields = map[string]int{
	"ssh-ed25519":                        2,
	"ssh-rsa":                            3,
	"ssh-dss":                            5,
	"ecdsa-sha2-nistp256":                3,
	"ecdsa-sha2-nistp384":                3,
	"ecdsa-sha2-nistp521":                3,
	"sk-ssh-ed25519@openssh.com":         3,
	"sk-ecdsa-sha2-nistp256@openssh.com": 4,
}

// ecdsaCurves maps each ECDSA key type to the curve name its blob must
// carry and the curve its point must lie on.
var ecdsaCurves = map[string]struct {
	name  string
	curve ecdh.Curve
}{
	"ecdsa-sha2-nistp256":                {"nistp256", ecdh.P256()},
	"ecdsa-sha2-nistp384":                {"nistp384", ecdh.P384()},
	"ecdsa-sha2-nistp521":                {"nistp521", ecdh.P521()},
	"sk-ecdsa-sha2-nistp256@openssh.com": {"nistp256", ecdh.P256()},
}

// validKey reports whether line is an authorized_keys entry with a
// well-formed SSH public key, read where sshd reads it: the first field, or
// the field after a leading options string. Its base64 data must split into
// length-prefixed fields that start with the named type, use up the data
// exactly, and have the shape that type needs. sshd rejects anything else
// (mangled or truncated data, a mismatched type, an ECDSA point off its
// curve), so such a line authorizes nothing and must not count as a cached
// key. A valid-looking pair later in the comment does not rescue it.
func validKey(line string) bool {
	line = strings.TrimSpace(line)
	if keyAt(line) {
		return true
	}
	opts, rest, ok := splitOptions(line)
	return ok && validOptions(opts) && keyAt(rest)
}

// Option names sshd accepts in authorized_keys (OpenSSH auth-options.c),
// matched case-insensitively. An entry with any other option is rejected
// whole, so its key authorizes nothing.
var (
	flagOptions = map[string]bool{
		"restrict": true, "cert-authority": true,
		"port-forwarding": true, "no-port-forwarding": true,
		"agent-forwarding": true, "no-agent-forwarding": true,
		"x11-forwarding": true, "no-x11-forwarding": true,
		"pty": true, "no-pty": true,
		"user-rc": true, "no-user-rc": true,
		"touch-required": true, "no-touch-required": true,
		"verify-required": true,
	}
	valueOptions = map[string]bool{
		"command": true, "environment": true, "expiry-time": true,
		"from": true, "permitlisten": true, "permitopen": true,
		"principals": true, "tunnel": true,
	}
)

// validOptions reports whether opts is a comma-separated list of options
// sshd knows: a flag, or a name with a double-quoted value.
func validOptions(opts string) bool {
	for _, opt := range splitOutsideQuotes(opts, ',') {
		name, value, hasValue := strings.Cut(opt, "=")
		name = strings.ToLower(name)
		switch {
		case !hasValue:
			if !flagOptions[name] {
				return false
			}
		case !valueOptions[name] || len(value) < 2 || value[0] != '"' || value[len(value)-1] != '"':
			return false
		}
	}
	return true
}

// splitOutsideQuotes splits s at each sep outside double quotes, where a
// backslash escapes a quote.
func splitOutsideQuotes(s string, sep byte) []string {
	var parts []string
	quoted, start := false, 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\' && quoted && i+1 < len(s) && s[i+1] == '"':
			i++
		case c == '"':
			quoted = !quoted
		case c == sep && !quoted:
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	return append(parts, s[start:])
}

// keyAt checks the "type base64" pair at the start of s.
func keyAt(s string) bool {
	fields := strings.Fields(s)
	if len(fields) < 2 {
		return false
	}
	blob, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		return false
	}
	parts, ok := wireStrings(blob)
	if !ok || len(parts) == 0 || string(parts[0]) != fields[0] {
		return false
	}
	return keyShapeOK(fields[0], parts)
}

// splitOptions splits off the leading authorized_keys options of s: text up
// to the first whitespace outside double quotes, where a backslash escapes
// a quote. ok is false if a quote is left open.
func splitOptions(s string) (opts, rest string, ok bool) {
	quoted := false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\' && quoted && i+1 < len(s) && s[i+1] == '"':
			i++
		case c == '"':
			quoted = !quoted
		case !quoted && (c == ' ' || c == '\t'):
			return s[:i], strings.TrimLeft(s[i:], " \t"), true
		}
	}
	return "", "", false
}

// keyShapeOK checks the decoded fields of a key of type typ. Types not in
// keyFields (certificates, future algorithms) only need to parse cleanly.
func keyShapeOK(typ string, parts [][]byte) bool {
	want, known := keyFields[typ]
	if !known {
		return len(parts) >= 2
	}
	if len(parts) != want {
		return false
	}
	for _, p := range parts[1:] {
		if len(p) == 0 {
			return false
		}
	}
	switch typ {
	case "ssh-ed25519", "sk-ssh-ed25519@openssh.com":
		return len(parts[1]) == 32
	}
	if c, ok := ecdsaCurves[typ]; ok {
		// NewPublicKey accepts only an uncompressed point on the curve.
		_, err := c.curve.NewPublicKey(parts[2])
		return string(parts[1]) == c.name && err == nil
	}
	return true
}

// wireStrings splits blob into SSH wire-format strings (uint32 length, then
// that many bytes). ok is false unless they use up blob exactly.
func wireStrings(blob []byte) (parts [][]byte, ok bool) {
	for len(blob) > 0 {
		if len(blob) < 4 {
			return nil, false
		}
		n := binary.BigEndian.Uint32(blob)
		if uint64(n) > uint64(len(blob)-4) {
			return nil, false
		}
		parts = append(parts, blob[4:4+n])
		blob = blob[4+n:]
	}
	return parts, true
}
