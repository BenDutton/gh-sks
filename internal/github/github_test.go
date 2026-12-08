package github

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestKeys(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/octocat.keys":
			w.Write([]byte("ssh-ed25519 AAAA1\r\n\nssh-rsa AAAA2\n"))
		case "/empty.keys":
		case "/ghost.keys":
			http.NotFound(w, r)
		case "/html.keys":
			w.Write([]byte("<html><body>error</body></html>\n"))
		case "/options.keys":
			w.Write([]byte("command=\"/bin/sh\" ssh-ed25519 AAAA1\n"))
		default:
			w.WriteHeader(http.StatusTooManyRequests)
		}
	}))
	defer srv.Close()
	c := New("test")
	c.BaseURL = srv.URL
	ctx := context.Background()

	keys, err := c.Keys(ctx, "octocat")
	if err != nil || len(keys) != 2 || keys[0] != "ssh-ed25519 AAAA1" || keys[1] != "ssh-rsa AAAA2" {
		t.Errorf("octocat = %q, %v", keys, err)
	}
	if keys, err := c.Keys(ctx, "empty"); err != nil || len(keys) != 0 {
		t.Errorf("empty = %q, %v", keys, err)
	}
	if _, err := c.Keys(ctx, "ghost"); !errors.Is(err, ErrNotFound) {
		t.Errorf("ghost err = %v, want ErrNotFound", err)
	}
	if _, err := c.Keys(ctx, "limited"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("limited err = %v, want transient error", err)
	}
	if _, err := c.Keys(ctx, "html"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("html err = %v, want error", err)
	}
	if _, err := c.Keys(ctx, "options"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("options err = %v, want error", err)
	}
}
