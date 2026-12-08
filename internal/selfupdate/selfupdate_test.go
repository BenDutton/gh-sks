package selfupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUpdate(t *testing.T) {
	payload := []byte("new binary")
	sum := sha256.Sum256(payload)
	checksums := hex.EncodeToString(sum[:]) + "  gh-sks_linux_amd64\n"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/checksums.txt":
			w.Write([]byte(checksums))
		case "/gh-sks_linux_amd64":
			w.Write(payload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	newUpdater := func(arch string) *Updater {
		return &Updater{
			BaseURL: srv.URL, HTTP: srv.Client(), GOOS: "linux", GOARCH: arch,
			VersionOf: func(context.Context, string) (string, error) { return "1.2.3", nil },
		}
	}

	target := filepath.Join(t.TempDir(), "gh-sks")
	os.WriteFile(target, []byte("old"), 0o755)

	v, err := newUpdater("amd64").Update(context.Background(), target)
	if err != nil || v != "1.2.3" {
		t.Fatalf("Update = %q, %v", v, err)
	}
	if got, _ := os.ReadFile(target); string(got) != string(payload) {
		t.Errorf("target = %q, want new binary", got)
	}

	checksums = strings.Repeat("0", 64) + "  gh-sks_linux_amd64\n"
	os.WriteFile(target, []byte("old"), 0o755)
	if _, err := newUpdater("amd64").Update(context.Background(), target); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Errorf("mismatch err = %v", err)
	}
	if _, err := newUpdater("arm64").Update(context.Background(), target); err == nil {
		t.Error("expected error for missing asset checksum")
	}
	if got, _ := os.ReadFile(target); string(got) != "old" {
		t.Errorf("target = %q, want untouched after failures", got)
	}
}
