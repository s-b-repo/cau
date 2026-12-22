package safehttp

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestValidateURLRefusesNonPublicLiteralHosts(t *testing.T) {
	for _, raw := range []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://10.0.0.5/feed",
		"http://100.64.0.1/internal",
		"http://192.168.1.1/feed",
		"http://127.0.0.1:8923/mcp",
		"http://[::1]/feed",
		"http://[::ffff:127.0.0.1]/feed",
		"http://localhost/feed",
		"ftp://example.com/feed",
		"gopher://example.com/feed",
	} {
		if err := ValidateURL(mustURL(t, raw), false); err == nil {
			t.Errorf("ValidateURL(%q) accepted, want refusal", raw)
		}
	}
	for _, raw := range []string{"https://example.com/feed", "https://203.0.113.9/feed", "http://github.com/x/y"} {
		if err := ValidateURL(mustURL(t, raw), false); err != nil {
			t.Errorf("ValidateURL(%q) = %v, want allow", raw, err)
		}
	}
	// The explicit operator opt-in is the only way a private host is fetched.
	if err := ValidateURL(mustURL(t, "http://127.0.0.1/feed"), true); err != nil {
		t.Errorf("allow-private should permit loopback: %v", err)
	}
}

// A redirect may move hosts over https (feeds move), but it may never
// downgrade to plaintext or land on a non-public literal host.
func TestRedirectDowngradeAndPrivateRefused(t *testing.T) {
	c := Client(Options{})
	via := []*http.Request{{URL: mustURL(t, "https://example.com/feed")}}
	down, _ := http.NewRequest(http.MethodGet, "http://example.com/feed", nil)
	if err := c.CheckRedirect(down, via); err == nil || !strings.Contains(err.Error(), "downgrade") {
		t.Errorf("https->http redirect = %v, want downgrade refusal", err)
	}
	meta, _ := http.NewRequest(http.MethodGet, "http://169.254.169.254/latest/", nil)
	if err := c.CheckRedirect(meta, via); err == nil {
		t.Error("redirect to 169.254.169.254 accepted, want refusal")
	}
	cross, _ := http.NewRequest(http.MethodGet, "https://objects.githubusercontent.com/feed", nil)
	if err := c.CheckRedirect(cross, via); err != nil {
		t.Errorf("https cross-host redirect = %v, want allow", err)
	}
	same, _ := http.NewRequest(http.MethodGet, "https://example.com/other", nil)
	if err := c.CheckRedirect(same, via); err != nil {
		t.Errorf("https same-host redirect = %v, want allow", err)
	}
}

// End-to-end over a real TLS test server: an https->http redirect is
// refused by the client, so the plaintext target is never requested.
func TestHTTPSRedirectDowngradeRefusedByClient(t *testing.T) {
	var plainHit bool
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		plainHit = true
		w.Write([]byte("secret"))
	}))
	defer plain.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", plain.URL+"/feed")
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()
	c := Client(Options{AllowPrivate: true, Transport: srv.Client().Transport})
	resp, err := c.Get(srv.URL + "/feed")
	if err == nil {
		if resp != nil {
			resp.Body.Close()
		}
		t.Fatal("https->http downgrade redirect was followed")
	}
	if plainHit {
		t.Error("the plaintext target was requested despite the downgrade refusal")
	}
	// An https same-host redirect over the same client works.
	okSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/feed" {
			w.Header().Set("Location", "/final")
			w.WriteHeader(http.StatusFound)
			return
		}
		w.Write([]byte("ok"))
	}))
	defer okSrv.Close()
	c2 := Client(Options{AllowPrivate: true, Transport: okSrv.Client().Transport})
	resp2, err := c2.Get(okSrv.URL + "/feed")
	if err != nil {
		t.Fatalf("https same-host redirect: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Errorf("https same-host redirect status = %d, want 200", resp2.StatusCode)
	}
}

func TestRedirectChainBound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/final" {
			w.Write([]byte("ok"))
			return
		}
		n, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/"))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		if n >= 4 {
			w.Header().Set("Location", "/final")
		} else {
			w.Header().Set("Location", "/"+strconv.Itoa(n+1))
		}
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()
	// The test server is loopback by construction; allow it explicitly, the
	// way an operator would for a local mirror. /0->...->/4->/final is five
	// redirects; starting at /0 the bound admits exactly that chain.
	c := Client(Options{AllowPrivate: true})
	resp, err := c.Get(srv.URL + "/0")
	if err != nil {
		t.Fatalf("five redirects should be allowed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 at /final", resp.StatusCode)
	}
	// Six redirects (/0 with one extra hop) must be refused: reuse a handler
	// that chains past the bound.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/"))
		w.Header().Set("Location", "/"+strconv.Itoa(n+1))
		w.WriteHeader(http.StatusFound)
	}))
	defer srv2.Close()
	if _, err := c.Get(srv2.URL + "/0"); err == nil {
		t.Error("an unbounded redirect chain was followed past the bound")
	}
}

func TestDialControlRefusesNonPublicIPs(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:443", "169.254.169.254:80", "10.0.0.1:443", "100.64.0.10:80", "[::1]:443", "[::ffff:127.0.0.1]:80"} {
		if err := safeDialControl("tcp4", addr, nil); err == nil {
			t.Errorf("safeDialControl(%q) accepted, want refusal", addr)
		}
	}
	if err := safeDialControl("tcp4", "203.0.113.9:443", nil); err != nil {
		t.Errorf("safeDialControl(public IP) = %v, want allow", err)
	}
	// End-to-end: AllowPrivate=false refuses dialing a local httptest server.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("should-not-reach"))
	}))
	defer srv.Close()
	c := Client(Options{AllowPrivate: false})
	if resp, err := c.Get(srv.URL); err == nil {
		resp.Body.Close()
		t.Fatal("Client with AllowPrivate=false dialed loopback server")
	}
}
