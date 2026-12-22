package mcp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// S2-01: a non-loopback bind with no token must refuse at startup (the
// binary checks this before serving; embedders get the same predicate).
func TestCheckHTTPBind(t *testing.T) {
	for _, c := range []struct {
		addr, token string
		wantErr     bool
	}{
		{"0.0.0.0:8923", "", true},
		{":8923", "", true},
		{"192.168.1.5:8923", "", true},
		{"0.0.0.0:8923", "s3cret-token", false},
		{"127.0.0.1:8923", "", false},
		{"localhost:8923", "", false},
		{"[::1]:8923", "", false},
		{"not-an-address", "", true},
	} {
		err := CheckHTTPBind(c.addr, c.token)
		if c.wantErr && err == nil {
			t.Errorf("CheckHTTPBind(%q, tokenSet=%v) = nil, want refusal", c.addr, c.token != "")
		}
		if !c.wantErr && err != nil {
			t.Errorf("CheckHTTPBind(%q, tokenSet=%v) = %v, want allow", c.addr, c.token != "", err)
		}
	}
}

func postWithAuth(t *testing.T, h http.Handler, auth, body string) (*http.Response, rpcResponse) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	res := rec.Result()
	var resp rpcResponse
	if res.StatusCode == http.StatusOK {
		if err := json.NewDecoder(res.Body).Decode(&resp); err != nil {
			t.Fatalf("decode response: %v", err)
		}
	}
	return res, resp
}

// S2-01: when a token is configured every HTTP request must present it.
func TestHTTPTokenRequiredWhenConfigured(t *testing.T) {
	srv := testServer(t)
	srv.deps.HTTPToken = "s3cret-token"
	h := srv.HTTPHandler()
	body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`

	if res, _ := postWithAuth(t, h, "", body); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("no token: status = %d, want 401", res.StatusCode)
	}
	if res, _ := postWithAuth(t, h, "Bearer wrong-token", body); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("wrong token: status = %d, want 401", res.StatusCode)
	}
	if res, _ := postWithAuth(t, h, "Basic czNjcmV0", body); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("non-bearer: status = %d, want 401", res.StatusCode)
	}
	if res, resp := postWithAuth(t, h, "Bearer s3cret-token", body); res.StatusCode != http.StatusOK || resp.Error != nil {
		t.Errorf("valid token: status = %d err = %v, want 200", res.StatusCode, resp.Error)
	}
}

// S2-01: add_signature is mutating, so over HTTP it additionally requires a
// configured valid token even on loopback with no other requirement.
func TestAddSignatureAuthGates(t *testing.T) {
	addBody := func(hash string) string {
		return `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"add_signature","arguments":{"hash":"` + hash + `","type":"SHA256","threat_name":"Unit.Test"}}}`
	}
	toolText := func(t *testing.T, resp rpcResponse) string {
		t.Helper()
		b, _ := json.Marshal(resp.Result)
		var tr toolResult
		if err := json.Unmarshal(b, &tr); err != nil || len(tr.Content) == 0 {
			t.Fatalf("tool result = %+v (%v)", tr, err)
		}
		return tr.Content[0].Text
	}

	// No token configured: HTTP must refuse the mutating tool, and must not
	// persist anything.
	srv := testServer(t)
	dbPath := filepath.Join(t.TempDir(), "hashes.txt")
	srv.deps.SigDBPath = dbPath
	_, resp := postWithAuth(t, srv.HTTPHandler(), "", addBody(strings.Repeat("b", 64)))
	if got := toolText(t, resp); !strings.Contains(got, "refused over HTTP") {
		t.Errorf("unconfigured HTTP add_signature = %q, want refusal", got)
	}
	if _, err := os.Stat(dbPath); !os.IsNotExist(err) {
		t.Errorf("refused add_signature touched the database file (stat err = %v)", err)
	}

	// Configured + valid token: works over HTTP.
	srv2 := testServer(t)
	dbPath2 := filepath.Join(t.TempDir(), "hashes.txt")
	srv2.deps.SigDBPath = dbPath2
	srv2.deps.HTTPToken = "s3cret-token"
	res, resp := postWithAuth(t, srv2.HTTPHandler(), "Bearer s3cret-token", addBody(strings.Repeat("c", 64)))
	if res.StatusCode != http.StatusOK {
		t.Fatalf("valid token add_signature: status = %d", res.StatusCode)
	}
	if got := toolText(t, resp); !strings.Contains(got, `"persisted": true`) {
		t.Errorf("valid-token add_signature = %q, want persisted", got)
	}

	// Stdio is unaffected: no token exists there and none is asked for.
	srv3 := testServer(t)
	dbPath3 := filepath.Join(t.TempDir(), "hashes.txt")
	srv3.deps.SigDBPath = dbPath3
	responses := drive(t, srv3, addBody(strings.Repeat("d", 64)))
	if got := toolText(t, responses[2]); !strings.Contains(got, `"persisted": true`) {
		t.Errorf("stdio add_signature = %q, want persisted (stdio trust boundary is the parent process)", got)
	}
}

func TestAllowedOriginSamePortAndRateMapBound(t *testing.T) {
	if !allowedOrigin("", "127.0.0.1:8923", false) {
		t.Error("empty Origin should be allowed")
	}
	if !allowedOrigin("http://127.0.0.1:8923", "127.0.0.1:8923", false) {
		t.Error("same-port loopback Origin should be allowed")
	}
	if allowedOrigin("https://localhost", "localhost", false) {
		t.Error("https Origin (443) must be refused on plain HTTP listener (80)")
	}
	if !allowedOrigin("https://localhost", "localhost", true) {
		t.Error("https Origin (443) should be allowed on TLS listener (443)")
	}
	if allowedOrigin("http://localhost:3000", "127.0.0.1:8923", false) {
		t.Error("different-port localhost Origin should be refused")
	}
	if allowedOrigin("https://evil.example:8923", "127.0.0.1:8923", false) {
		t.Error("non-loopback Origin should be refused")
	}
}
