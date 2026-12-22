package mcp

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// HTTP transport (the MCP "streamable HTTP" transport, JSON subset).
//
// A single endpoint accepts a JSON-RPC message by POST and returns the
// JSON-RPC response as application/json. The full streamable-HTTP transport
// also allows a server to stream notifications back over Server-Sent Events;
// this server never sends unsolicited messages, so the JSON response subset is
// a complete and conformant implementation for it. GET (the SSE channel) is
// therefore answered with 405.
//
// Requests are dispatched one at a time (callMu): the stdio transport is
// inherently serial, and the signature database's Add is not concurrency safe,
// so the HTTP transport matches that contract rather than racing it.

// maxHTTPBody caps a single request body. MCP messages are small; a scan reads
// files from disk, not from the request body.
const maxHTTPBody = 4 << 20 // 4 MiB

// HTTPHandler returns an http.Handler that serves the MCP endpoint. Mount it
// at the path of your choice (the handler itself does not route on path, so a
// single endpoint like /mcp is typical).
func (s *Server) HTTPHandler() http.Handler {
	return http.HandlerFunc(s.serveHTTP)
}

// CheckHTTPBind refuses a non-loopback bind with no configured token: at
// startup, not as a warning — anyone who can reach a non-loopback socket
// could otherwise drive the scanner (and, token gates aside, read every
// file under the --root sandbox) with no credential at all.
func CheckHTTPBind(addr, token string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("mcp: invalid --http address %q: %w", addr, err)
	}
	if token == "" && !IsLoopbackHost(host) {
		return fmt.Errorf("mcp: refusing to bind non-loopback address %q without a bearer token: pass --token or set $CAU_MCP_TOKEN, or bind loopback (127.0.0.1)", addr)
	}
	return nil
}

// bearerValid reports whether header is `Authorization: Bearer <token>`
// matching the configured token, compared in constant time over digests so
// length and prefix timing do not leak the token.
func bearerValid(header, token string) bool {
	if token == "" {
		return false
	}
	parts := strings.Fields(header)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return false
	}
	presented := sha256.Sum256([]byte(parts[1]))
	want := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(presented[:], want[:]) == 1
}

type authFailWindow struct {
	count int
	since time.Time
}

var (
	mcpAuthFailMu sync.Mutex
	mcpAuthFails  = map[string]*authFailWindow{}
)

const (
	mcpAuthFailLimit    = 60
	mcpAuthFailWindow   = time.Minute
	maxMCPAuthFailHosts = 4096
)

func checkMCPAuthRateLimit(remoteAddr string, now time.Time) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	mcpAuthFailMu.Lock()
	defer mcpAuthFailMu.Unlock()
	w := mcpAuthFails[host]
	if w == nil || now.Sub(w.since) > mcpAuthFailWindow {
		return true
	}
	return w.count < mcpAuthFailLimit
}

func recordMCPAuthFailure(remoteAddr string, now time.Time) {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	mcpAuthFailMu.Lock()
	defer mcpAuthFailMu.Unlock()
	if w, ok := mcpAuthFails[host]; ok {
		if now.Sub(w.since) > mcpAuthFailWindow {
			w.count = 1
			w.since = now
		} else {
			w.count++
		}
		return
	}
	if len(mcpAuthFails) >= maxMCPAuthFailHosts {
		var oldestKey string
		var oldestTime time.Time
		for k, w := range mcpAuthFails {
			if now.Sub(w.since) > mcpAuthFailWindow {
				delete(mcpAuthFails, k)
				continue
			}
			if oldestKey == "" || w.since.Before(oldestTime) {
				oldestKey, oldestTime = k, w.since
			}
		}
		if len(mcpAuthFails) >= maxMCPAuthFailHosts && oldestKey != "" {
			delete(mcpAuthFails, oldestKey)
		}
	}
	mcpAuthFails[host] = &authFailWindow{count: 1, since: now}
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if !allowedOrigin(r.Header.Get("Origin"), r.Host, r.TLS != nil) {
		http.Error(w, "origin not allowed", http.StatusForbidden)
		return
	}
	now := time.Now()
	if s.deps.HTTPToken != "" && !checkMCPAuthRateLimit(r.RemoteAddr, now) {
		http.Error(w, "too many authentication failures", http.StatusTooManyRequests)
		return
	}
	// When a token is configured it is required on every request, loopback
	// or not. (Unconfigured loopback stays open to local agents — except
	// add_signature, which dispatchEnv refuses; and unconfigured
	// non-loopback does not start at all, per CheckHTTPBind at the binary's
	// startup; embedders mounting HTTPHandler should call it too.)
	authed := bearerValid(r.Header.Get("Authorization"), s.deps.HTTPToken)
	if s.deps.HTTPToken != "" && !authed {
		recordMCPAuthFailure(r.RemoteAddr, now)
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	switch r.Method {
	case http.MethodPost:
		s.handleHTTPPost(w, r, transportEnv{http: true, tokenOK: authed})
	case http.MethodDelete:
		// Session termination. This server keeps no session state, so there is
		// nothing to tear down.
		w.WriteHeader(http.StatusNoContent)
	case http.MethodGet:
		// The optional server->client SSE stream. Unused: the server sends no
		// unsolicited messages.
		w.Header().Set("Allow", "POST, DELETE")
		http.Error(w, "this server streams no server-initiated messages; use POST", http.StatusMethodNotAllowed)
	default:
		w.Header().Set("Allow", "POST, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// allowedOrigin implements the transport's rule that a server must validate
// Origin. A browser attaches one to every cross-site POST, including one DNS
// rebinding has aimed at 127.0.0.1, and without this check any page an analyst
// opens could call add_signature. Agents and SDKs send no Origin at all.
func allowedOrigin(origin, reqHost string, isTLS bool) bool {
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	if !IsLoopbackHost(u.Hostname()) {
		return false
	}
	// Require same authority (host + port) as the request Host header so an
	// unrelated web app on another localhost port cannot drive /mcp cross-origin.
	// Default the server port from r.TLS (not the attacker-controlled Origin scheme).
	originPort := u.Port()
	if originPort == "" {
		if u.Scheme == "https" {
			originPort = "443"
		} else {
			originPort = "80"
		}
	}
	_, reqPort, splitErr := net.SplitHostPort(reqHost)
	if splitErr != nil {
		if isTLS {
			reqPort = "443"
		} else {
			reqPort = "80"
		}
	}
	return originPort == reqPort
}

// IsLoopbackHost reports whether host names this machine's loopback interface.
func IsLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (s *Server) handleHTTPPost(w http.ResponseWriter, r *http.Request, env transportEnv) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxHTTPBody))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, rpcResponse{
			JSONRPC: "2.0", Error: errf(codeParseError, "reading request body: %v", err),
		})
		return
	}

	var req rpcRequest
	if jerr := json.Unmarshal(body, &req); jerr != nil {
		writeJSON(w, http.StatusBadRequest, rpcResponse{
			JSONRPC: "2.0", Error: errf(codeParseError, "parse error: %v", jerr),
		})
		return
	}

	s.callMu.Lock()
	result, rerr := s.dispatchEnv(&req, env)
	s.callMu.Unlock()

	// A notification (no id) expects no response body.
	if req.isNotification() {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	resp := rpcResponse{JSONRPC: "2.0", ID: req.ID}
	if rerr != nil {
		resp.Error = rerr
	} else {
		resp.Result = result
	}
	writeJSON(w, http.StatusOK, resp)
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}
