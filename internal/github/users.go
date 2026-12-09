package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// DefaultAPIURL is the GitHub REST API host.
const DefaultAPIURL = "https://api.github.com"

// ErrRateLimited means the GitHub API refused the request with HTTP 403 or
// 429, normally because the hourly limit for unauthenticated requests is
// used up. It never confirms anything about the user.
var ErrRateLimited = errors.New("GitHub API rate limit exceeded")

const maxUserBodyBytes = 1 << 20

// User identifies a GitHub account.
type User struct {
	Login string
	ID    int64
}

// UserLookup is the result of LookupUser.
type UserLookup struct {
	User
	// ETag identifies this response, for a later conditional request.
	ETag string
	// NotModified means GitHub answered 304 to a conditional request: the
	// user is unchanged since the response with the given ETag, and User is
	// zero.
	NotModified bool
}

// LookupUser returns the account that currently holds the username name.
// When etag is non-empty the request is conditional and an unchanged user
// is reported with NotModified. It returns ErrNotFound when no account has
// the name and ErrRateLimited on HTTP 403 or 429. Any other error is
// transient.
func (c *Client) LookupUser(ctx context.Context, name, etag string) (UserLookup, error) {
	u, resp, err := c.getUser(ctx, "/users/"+url.PathEscape(name), etag)
	if err != nil {
		return UserLookup{}, err
	}
	if resp.StatusCode == http.StatusNotModified {
		return UserLookup{ETag: etag, NotModified: true}, nil
	}
	return UserLookup{User: u, ETag: resp.Header.Get("ETag")}, nil
}

// UserByID returns the account with the given ID, whatever it is called
// now. Errors are as for LookupUser.
func (c *Client) UserByID(ctx context.Context, id int64) (User, error) {
	u, _, err := c.getUser(ctx, "/user/"+strconv.FormatInt(id, 10), "")
	return u, err
}

func (c *Client) apiURL() string {
	if c.APIURL != "" {
		return strings.TrimRight(c.APIURL, "/")
	}
	return DefaultAPIURL
}

func (c *Client) getUser(ctx context.Context, path, etag string) (User, *http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.apiURL()+path, nil)
	if err != nil {
		return User{}, nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if c.UserAgent != "" {
		req.Header.Set("User-Agent", c.UserAgent)
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return User{}, nil, err
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotModified:
		if etag == "" {
			return User{}, nil, fmt.Errorf("unexpected HTTP status %s", resp.Status)
		}
		return User{}, resp, nil
	case http.StatusNotFound:
		return User{}, nil, ErrNotFound
	case http.StatusForbidden, http.StatusTooManyRequests:
		return User{}, nil, ErrRateLimited
	default:
		return User{}, nil, fmt.Errorf("unexpected HTTP status %s", resp.Status)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxUserBodyBytes+1))
	if err != nil {
		return User{}, nil, err
	}
	if len(body) > maxUserBodyBytes {
		return User{}, nil, fmt.Errorf("GitHub API response exceeds %d byte limit", maxUserBodyBytes)
	}
	var v struct {
		Login string `json:"login"`
		ID    int64  `json:"id"`
	}
	if err := json.Unmarshal(body, &v); err != nil {
		return User{}, nil, fmt.Errorf("decoding GitHub API response: %w", err)
	}
	if v.ID <= 0 || v.Login == "" {
		return User{}, nil, errors.New("GitHub API response has no user id or login")
	}
	return User{Login: v.Login, ID: v.ID}, resp, nil
}

// SharedFailure reports whether err affects every GitHub API request, not
// only the username it was for: a rate limit, a transport failure or a
// cancelled or timed-out context.
func SharedFailure(err error) bool {
	var ue *url.Error
	return errors.Is(err, ErrRateLimited) || errors.As(err, &ue) ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}
