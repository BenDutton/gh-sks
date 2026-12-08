// Package selfupdate replaces the running binary with the latest release.
package selfupdate

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// DefaultBaseURL serves the latest release assets.
const DefaultBaseURL = "https://github.com/BenDutton/gh-sks/releases/latest/download"

// AssetName returns the release asset name for a platform.
func AssetName(goos, goarch string) string {
	return fmt.Sprintf("gh-sks_%s_%s", goos, goarch)
}

// Updater downloads and installs release binaries.
type Updater struct {
	BaseURL string
	HTTP    *http.Client
	GOOS    string
	GOARCH  string
	// VersionOf reports the version of the binary at path. It doubles as a
	// smoke test that the download is runnable on this host.
	VersionOf func(ctx context.Context, path string) (string, error)
}

// New returns an Updater for the current platform.
func New() *Updater {
	return &Updater{
		BaseURL:   DefaultBaseURL,
		HTTP:      &http.Client{Timeout: 60 * time.Second},
		GOOS:      runtime.GOOS,
		GOARCH:    runtime.GOARCH,
		VersionOf: binaryVersion,
	}
}

// Update replaces the binary at target and returns the new version.
func (u *Updater) Update(ctx context.Context, target string) (string, error) {
	asset := AssetName(u.GOOS, u.GOARCH)

	sums, err := u.get(ctx, "checksums.txt")
	if err != nil {
		return "", err
	}
	want, err := findChecksum(sums, asset)
	if err != nil {
		return "", err
	}

	tmp, err := os.CreateTemp(filepath.Dir(target), ".gh-sks-update-*")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	body, err := u.open(ctx, asset)
	if err != nil {
		tmp.Close()
		return "", err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(tmp, h), body)
	body.Close()
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", fmt.Errorf("downloading %s: %w", asset, err)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return "", fmt.Errorf("checksum mismatch for %s: got %s, want %s", asset, got, want)
	}
	if err := os.Chmod(tmpName, 0o755); err != nil {
		return "", err
	}
	version, err := u.VersionOf(ctx, tmpName)
	if err != nil {
		return "", fmt.Errorf("verifying downloaded binary: %w", err)
	}
	if err := os.Rename(tmpName, target); err != nil {
		return "", err
	}
	return version, nil
}

func (u *Updater) open(ctx context.Context, name string) (io.ReadCloser, error) {
	url := strings.TrimRight(u.BaseURL, "/") + "/" + name
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := u.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	return resp.Body, nil
}

func (u *Updater) get(ctx context.Context, name string) (string, error) {
	body, err := u.open(ctx, name)
	if err != nil {
		return "", err
	}
	defer body.Close()
	b, err := io.ReadAll(io.LimitReader(body, 1<<20))
	return string(b), err
}

// findChecksum parses sha256sum output ("<hex>  <name>").
func findChecksum(sums, asset string) (string, error) {
	sc := bufio.NewScanner(strings.NewReader(sums))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 2 && strings.TrimPrefix(fields[1], "*") == asset {
			return strings.ToLower(fields[0]), nil
		}
	}
	return "", fmt.Errorf("no checksum for %s in checksums.txt", asset)
}

func binaryVersion(ctx context.Context, path string) (string, error) {
	out, err := exec.CommandContext(ctx, path, "version").Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(out)), "gh-sks")), nil
}
