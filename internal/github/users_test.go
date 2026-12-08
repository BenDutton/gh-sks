package github

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestLookupUser(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != "test" || r.Header.Get("Accept") != "application/vnd.github+json" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch r.URL.Path {
		case "/users/octocat":
			if r.Header.Get("If-None-Match") == `"v1"` {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", `"v1"`)
			w.Write([]byte(`{"login":"octocat","id":583231,"type":"User"}`))
		case "/user/583231":
			w.Write([]byte(`{"login":"OctoCat2","id":583231}`))
		case "/users/ghost":
			http.NotFound(w, r)
		case "/users/limited":
			w.WriteHeader(http.StatusForbidden)
		case "/users/limited2":
			w.WriteHeader(http.StatusTooManyRequests)
		case "/users/garbage":
			w.Write([]byte(`<html>`))
		case "/users/noid":
			w.Write([]byte(`{"login":"noid"}`))
		case "/users/stray304":
			w.WriteHeader(http.StatusNotModified)
		default:
			w.WriteHeader(http.StatusBadGateway)
		}
	}))
	defer srv.Close()
	c := New("test")
	c.APIURL = srv.URL
	ctx := context.Background()

	u, err := c.LookupUser(ctx, "octocat", "")
	if err != nil || u.ID != 583231 || u.Login != "octocat" || u.ETag != `"v1"` || u.NotModified {
		t.Errorf("octocat = %+v, %v", u, err)
	}
	u, err = c.LookupUser(ctx, "octocat", `"v1"`)
	if err != nil || !u.NotModified || u.ID != 0 || u.ETag != `"v1"` {
		t.Errorf("octocat conditional = %+v, %v", u, err)
	}
	if byID, err := c.UserByID(ctx, 583231); err != nil || byID.Login != "OctoCat2" {
		t.Errorf("UserByID = %+v, %v", byID, err)
	}
	if _, err := c.LookupUser(ctx, "ghost", ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("ghost err = %v, want ErrNotFound", err)
	}
	for _, name := range []string{"limited", "limited2"} {
		if _, err := c.LookupUser(ctx, name, ""); !errors.Is(err, ErrRateLimited) {
			t.Errorf("%s err = %v, want ErrRateLimited", name, err)
		}
	}
	for _, name := range []string{"garbage", "noid", "stray304", "broken"} {
		if _, err := c.LookupUser(ctx, name, ""); err == nil || errors.Is(err, ErrNotFound) || errors.Is(err, ErrRateLimited) {
			t.Errorf("%s err = %v, want transient error", name, err)
		}
	}
}
