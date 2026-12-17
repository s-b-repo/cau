package heldout

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// S2-06: only http/https downloads, whatever the URL says.
func TestDownloadOnceRefusesNonHTTPScheme(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "cache.zip")
	for _, u := range []string{"ftp://example.com/x.zip", "gopher://example.com/x", "file:///etc/passwd"} {
		if _, _, err := downloadOnce(context.Background(), u, dest, http.DefaultClient); err == nil || !strings.Contains(err.Error(), "scheme") {
			t.Errorf("downloadOnce(%q) err = %v, want scheme refusal", u, err)
		}
	}
}

// S2-06: a symlinked download cache is refused and its target untouched.
func TestDownloadOnceRefusesSymlinkCache(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("zipbytes"))
	}))
	defer srv.Close()
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim.zip")
	if err := os.WriteFile(victim, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "cache.zip")
	if err := os.Symlink(victim, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, _, err := downloadOnce(context.Background(), srv.URL+"/x.zip", link, srv.Client()); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("downloadOnce onto a symlink cache err = %v, want refusal", err)
	}
	if got, _ := os.ReadFile(victim); string(got) != "keep" {
		t.Errorf("symlink target = %q, want untouched", got)
	}
}

// S2-06: the download deadline bounds a trickling server.
func TestPullDownloadDeadlineBoundsTrickle(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		fmt.Fprint(w, "partial")
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		select {
		case <-r.Context().Done():
		case <-time.After(10 * time.Second):
		}
	}))
	defer srv.Close()
	start := time.Now()
	_, err := Pull(context.Background(), &DB{}, func(*DB) error { return nil }, PullOptions{
		URL:     srv.URL + "/export.zip",
		Cache:   filepath.Join(t.TempDir(), "cache.zip"),
		Timeout: 300 * time.Millisecond,
		Retries: 5,
	})
	if err == nil {
		t.Fatal("trickling download succeeded past its deadline")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("deadline took %s to stop a trickle, want prompt", elapsed)
	}
}

// S2-06/S2-05: a redirect onto a link-local literal host is refused.
func TestPullRedirectToLinkLocalRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "http://169.254.169.254/latest/")
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()
	_, err := Pull(context.Background(), &DB{}, func(*DB) error { return nil }, PullOptions{
		URL:     srv.URL + "/export.zip",
		Cache:   filepath.Join(t.TempDir(), "cache.zip"),
		Client:  srv.Client(),
		Retries: 1,
		Timeout: 5 * time.Second,
	})
	if err == nil || !strings.Contains(err.Error(), "169.254") && !strings.Contains(err.Error(), "non-public") && !strings.Contains(err.Error(), "safehttp") {
		t.Fatalf("redirect to 169.254.169.254 err = %v, want refusal", err)
	}
}
