// Package attribution maps SSH key fingerprints back to the GitHub users and
// Linux accounts gh-sks manages, so logins to shared accounts can be traced
// to a person.
package attribution

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
)

const sha256Prefix = "SHA256:"

// ErrNoKey means a line holds no recognizable SSH public key.
var ErrNoKey = errors.New("no SSH public key found")

// Fingerprint returns the OpenSSH SHA256 fingerprint ("SHA256:<base64>") of
// an authorized_keys style line. Leading options and trailing comments are
// ignored.
func Fingerprint(line string) (string, error) {
	fields := strings.Fields(line)
	for i := 1; i < len(fields); i++ {
		blob, err := base64.StdEncoding.DecodeString(fields[i])
		if err != nil || !blobHasType(blob, fields[i-1]) {
			continue
		}
		sum := sha256.Sum256(blob)
		return sha256Prefix + base64.RawStdEncoding.EncodeToString(sum[:]), nil
	}
	return "", ErrNoKey
}

// blobHasType reports whether an SSH wire-format key blob starts with the
// length-prefixed key type name.
func blobHasType(blob []byte, keyType string) bool {
	if len(blob) < 4 {
		return false
	}
	n := binary.BigEndian.Uint32(blob)
	return uint64(n) == uint64(len(keyType)) && len(blob) >= 4+len(keyType) &&
		bytes.Equal(blob[4:4+len(keyType)], []byte(keyType))
}

// NormalizeFingerprint accepts a SHA256 fingerprint with or without the
// "SHA256:" prefix (and with or without base64 padding) and returns it in
// the form sshd logs. ok is false if s is not a SHA256 fingerprint.
func NormalizeFingerprint(s string) (fp string, ok bool) {
	s = strings.TrimSpace(s)
	if len(s) >= len(sha256Prefix) && strings.EqualFold(s[:len(sha256Prefix)], sha256Prefix) {
		s = s[len(sha256Prefix):]
	}
	s = strings.TrimRight(s, "=")
	b, err := base64.RawStdEncoding.DecodeString(s)
	if err != nil || len(b) != sha256.Size {
		return "", false
	}
	return sha256Prefix + s, true
}
