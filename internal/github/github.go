// Package github fetches users' public SSH keys from github.com/<user>.keys
// and looks up account IDs through the GitHub REST API.
package github

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DefaultBaseURL is the host serving /<user>.keys.
const DefaultBaseURL = "https://github.com"

// ErrNotFound means GitHub confirmed the user does not exist (HTTP 404).
// Any other error returned by Keys should be treated as transient.
var ErrNotFound = errors.New("github user not found")

const maxBodyBytes = 1 << 20

// Client fetches public keys.
type Client struct {
	BaseURL   string
	APIURL    string // defaults to DefaultAPIURL
	HTTP      *http.Client
	UserAgent string
}

// New returns a Client with sensible defaults.
func New(userAgent string) *Client {
	return &Client{
		BaseURL:   DefaultBaseURL,
		APIURL:    DefaultAPIURL,
		HTTP:      &http.Client{Timeout: 10 * time.Second},
		UserAgent: userAgent,
	}
}

// URL returns the keys URL for user.
func (c *Client) URL(user string) string {
	return strings.TrimRight(c.BaseURL, "/") + "/" + url.PathEscape(user) + ".keys"
}

// Keys returns the user's public keys. An empty, nil-error result means
// GitHub confirmed the user has no keys.
func (c *Client) Keys(ctx context.Context, user string) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.URL(user), nil)
	if err != nil {
		return nil, err
	}
	if c.UserAgent != "" {
		req.Header.Set("User-Agent", c.UserAgent)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, ErrNotFound
	default:
		return nil, fmt.Errorf("unexpected HTTP status %s", resp.Status)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxBodyBytes {
		return nil, fmt.Errorf("response for %s exceeds %d byte limit", user, maxBodyBytes)
	}

	var keys []string
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 64*1024), maxBodyBytes)
	for sc.Scan() {
		k := strings.TrimSpace(sc.Text())
		if k == "" {
			continue
		}
		if !isValidPublicKey(k) {
			return nil, fmt.Errorf("unexpected key format in response for %s", user)
		}
		keys = append(keys, k)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return keys, nil
}

// isValidPublicKey checks that line looks like a raw "<type> <base64>" SSH
// public key from github.com/<user>.keys, without authorized_keys options.
func isValidPublicKey(line string) bool {
	fields := strings.Fields(line)
	if len(fields) != 2 {
		return false
	}
	keyType := fields[0]
	return strings.HasPrefix(keyType, "ssh-") ||
		strings.HasPrefix(keyType, "ecdsa-") ||
		strings.HasPrefix(keyType, "sk-")
}
