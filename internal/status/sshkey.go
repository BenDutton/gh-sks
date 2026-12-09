package status

import (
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

// validKey reports whether line holds a well-formed SSH public key: base64
// key data whose length-prefixed fields start with the key type named
// before it and use up the data exactly, with the field count that type
// needs. sshd rejects anything else (mangled or truncated data, a mismatched
// type), so such a line authorizes nothing and must not count as a cached
// key. Leading options and trailing comments are skipped, as sshd does.
func validKey(line string) bool {
	fields := strings.Fields(line)
	for i := 1; i < len(fields); i++ {
		blob, err := base64.StdEncoding.DecodeString(fields[i])
		if err != nil {
			continue
		}
		parts, ok := wireStrings(blob)
		if !ok || len(parts) == 0 || string(parts[0]) != fields[i-1] {
			continue
		}
		return keyShapeOK(fields[i-1], parts)
	}
	return false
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
	switch typ {
	case "ssh-ed25519":
		return len(parts[1]) == 32
	case "sk-ssh-ed25519@openssh.com":
		return len(parts[1]) == 32 && len(parts[2]) > 0
	}
	for _, p := range parts[1:] {
		if len(p) == 0 {
			return false
		}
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
