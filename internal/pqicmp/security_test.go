package pqicmp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDashboardCSPAndNoInlineHandlers(t *testing.T) {
	priv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	d, err := NewDashboard(DashboardOptions{PrivateKey: priv})
	if err != nil {
		t.Fatal(err)
	}
	h := d.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status = %d", rec.Code)
	}
	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self';") || strings.Contains(csp, "script-src 'self' 'unsafe-inline'") {
		t.Fatalf("unexpected script-src CSP: %q", csp)
	}
	body := rec.Body.String()
	for _, bad := range []string{"onclick=", "onchange=", "oninput=", "onsubmit="} {
		if strings.Contains(body, bad) {
			t.Errorf("dashboard HTML still contains inline handler %q", bad)
		}
	}
	if !strings.Contains(body, `<script src="/dashboard.js"></script>`) {
		t.Error("dashboard HTML missing external /dashboard.js reference")
	}

	jsRec := httptest.NewRecorder()
	h.ServeHTTP(jsRec, httptest.NewRequest(http.MethodGet, "/dashboard.js", nil))
	if jsRec.Code != http.StatusOK {
		t.Fatalf("GET /dashboard.js status = %d", jsRec.Code)
	}
	if !strings.Contains(jsRec.Body.String(), "addEventListener('click'") {
		t.Error("dashboard.js missing delegated click listener")
	}
	for _, bad := range []string{"onclick=", "onchange=", "oninput="} {
		if strings.Contains(jsRec.Body.String(), bad) {
			t.Errorf("dashboard.js emits inline handler %q", bad)
		}
	}
}

func TestPollResponseBoardSignatureAndEmptyIsolateGuard(t *testing.T) {
	priv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	d, err := NewDashboard(DashboardOptions{PrivateKey: priv})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(d.Handler())
	defer srv.Close()

	_, agSignPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	agPQPriv, agPQPub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := RegisterRemoteAgent(ctx, srv.URL, "sec-ag-1", "host1", "linux", "amd64", "grp", "https", agSignPriv, agPQPub, "", "", srv.Client()); err != nil {
		t.Fatalf("register: %v", err)
	}
	// Correct pinned board signing key succeeds.
	if _, err := PollEncryptedCommandsVerified(ctx, srv.URL, "sec-ag-1", agSignPriv, agPQPriv, d.BoardSignPubKey(), "", "", srv.Client()); err != nil {
		t.Fatalf("verified poll failed: %v", err)
	}
	// Wrong pinned board signing key fails closed.
	wrongPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := PollEncryptedCommandsVerified(ctx, srv.URL, "sec-ag-1", agSignPriv, agPQPriv, wrongPub, "", "", srv.Client()); err == nil {
		t.Fatal("poll accepted response signed by wrong board key")
	}

	// Empty host isolation allowlist must be refused to prevent lockout.
	ops := newRealAgentOps(t.TempDir())
	if _, err := ops.Isolate(ctx, SeriousCommand{CommandID: "c1", Action: PermCommandIsolate, Artifact: "host"}); err == nil {
		t.Fatal("expected empty host isolation allowlist to be refused")
	}
}

func TestCloudflareAndAuditAndOriginHardening(t *testing.T) {
	if got := cfJWKSURL(CloudflareConfig{AccessJWKSURL: "http://evil.example/certs"}); got != "" {
		t.Errorf("expected non-loopback http JWKS URL to be rejected, got %q", got)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Cf-Access-Jwt-Assertion", "a.b.c")
	if err := ValidateCloudflareAccess(req, CloudflareConfig{
		Enabled:          true,
		RequireCFAccess:  true,
		AccessTeamDomain: "team.cloudflareaccess.com",
	}, time.Now()); err == nil || !strings.Contains(err.Error(), "AccessAudience") {
		t.Errorf("expected empty AccessAudience fail-closed error, got %v", err)
	}

	// Genesis entry tampering must fail VerifyChain.
	al := NewAuditLog("", 10)
	e := al.Record("alice", "127.0.0.1", "test", nil, "", "", "allow", "ok")
	e.PrevHash = strings.Repeat("f", 64)
	e.EntryHash = hashAuditEntry(e)
	al.entries[0] = e
	if al.VerifyChain() {
		t.Error("VerifyChain accepted tampered genesis PrevHash")
	}

	// checkSameOrigin refuses scheme mismatch.
	post := httptest.NewRequest(http.MethodPost, "http://console.example/api/v1/commands", nil)
	post.Host = "console.example"
	post.Header.Set("Origin", "https://console.example")
	if err := checkSameOrigin(post, CloudflareConfig{}); err == nil {
		t.Error("checkSameOrigin accepted https Origin for plain http request")
	}

	// Register replay marker is NOT consumed when enrollment token fails.
	priv, _, _ := GenerateKeyPair()
	d, err := NewDashboard(DashboardOptions{PrivateKey: priv, RequireEnrollToken: true, BootstrapEnrollToken: "good-tok"})
	if err != nil {
		t.Fatal(err)
	}
	_, agPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, agPQPub, _ := GenerateKeyPair()
	pqText := string(agPQPub.MarshalText())
	ts := time.Now().UTC().Unix()
	msg := registerCanonicalMsg("ag-unauth", ts, pqText, "grp", "bad-tok")
	sig := ed25519.Sign(agPriv, []byte(msg))
	payload, _ := json.Marshal(AgentRegisterRequest{
		AgentID:      "ag-unauth",
		Group:        "grp",
		EnrollToken:  "bad-tok",
		Timestamp:    ts,
		Ed25519Pub:   base64.StdEncoding.EncodeToString(agPriv.Public().(ed25519.PublicKey)),
		PQPubKeyText: pqText,
		SignatureB64: base64.StdEncoding.EncodeToString(sig),
	})
	rec := httptest.NewRecorder()
	d.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/agents/register", strings.NewReader(string(payload))))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad token status = %d, want 401", rec.Code)
	}
	d.mu.RLock()
	n := len(d.seenAgentSigs)
	d.mu.RUnlock()
	if n != 0 {
		t.Fatalf("unauthenticated register polluted seenAgentSigs (%d entries)", n)
	}

	// Length-prefixed canonical encoding removes '|' field ambiguity.
	if ackCanonicalMsg("a|b", "c", "ok", "d", 1) == ackCanonicalMsg("a", "b|c", "ok", "d", 1) {
		t.Fatal("ackCanonicalMsg collided across '|' boundary")
	}

	// VerifyChain catches sequence gaps / truncation when len < maxItems.
	al2 := NewAuditLog("", 10)
	e1 := al2.Record("alice", "127.0.0.1", "t1", nil, "", "", "allow", "")
	e2 := al2.Record("alice", "127.0.0.1", "t2", nil, "", "", "allow", "")
	al2.entries = []AuditEntry{e2}
	if al2.VerifyChain() {
		t.Fatal("VerifyChain accepted truncated audit log missing seq 1")
	}
	_ = e1

	// Suspended agent cannot ack commands to self-unsuspend.
	_, sp, _ := ed25519.GenerateKey(rand.Reader)
	_, sq, _ := GenerateKeyPair()
	d2, err := NewDashboard(DashboardOptions{PrivateKey: priv})
	if err != nil {
		t.Fatal(err)
	}
	srv2 := httptest.NewServer(d2.Handler())
	defer srv2.Close()
	if err := RegisterRemoteAgent(context.Background(), srv2.URL, "ag-susp", "h", "linux", "amd64", "g", "https", sp, sq, "", "", srv2.Client()); err != nil {
		t.Fatalf("register suspended test agent: %v", err)
	}
	d2.mu.Lock()
	d2.agents["ag-susp"].Status = "suspended"
	d2.commands = append(d2.commands, &SeriousCommand{
		CommandID: "cmd-uniso", Action: PermCommandIsolate, Targets: []string{"ag-susp"}, Artifact: "unisolate", Status: "dispatched",
		dispatchedAgents: map[string]bool{"ag-susp": true}, AgentReceipts: map[string]string{},
	})
	d2.mu.Unlock()
	if err := AckRemoteCommand(context.Background(), srv2.URL, "ag-susp", "cmd-uniso", "executed", "lifted", sp, "", "", srv2.Client()); err == nil {
		t.Fatal("suspended agent ack succeeded")
	}
	d2.mu.RLock()
	st := d2.agents["ag-susp"].Status
	d2.mu.RUnlock()
	if st != "suspended" {
		t.Fatalf("suspended agent changed status to %q", st)
	}
}

type noopRelayTransport struct{}

func (noopRelayTransport) SendEcho(context.Context, string, uint16, uint16, []byte) error {
	return nil
}
func (noopRelayTransport) RecvEcho(context.Context) (string, uint16, uint16, []byte, error) {
	return "", 0, 0, nil, nil
}
func (noopRelayTransport) Close() error { return nil }

func TestRelayChallengePayloadBindingRoundTrip(t *testing.T) {
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	acl := NewACLPolicy(1)
	admin, err := acl.AddUser("alice", RoleAdmin, []string{"*"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	relay, err := NewSender(SenderOptions{
		Recipient: pub,
		Transport: noopRelayTransport{},
		Targets:   []string{"127.0.0.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	d, err := NewDashboard(DashboardOptions{PrivateKey: priv, ACL: acl, Relay: relay})
	if err != nil {
		t.Fatal(err)
	}
	h := d.Handler()

	// Missing payload_sha256 must be rejected for relay:send.
	badChBody, _ := json.Marshal(ChallengeRequest{Username: "alice", Action: PermRelaySend, Artifact: "art", Reason: "r1"})
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/challenge", strings.NewReader(string(badChBody))))
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("missing payload_sha256 status = %d, want 400", badRec.Code)
	}

	issueAndCodes := func(payload string) (string, string, string) {
		sum := sha256.Sum256([]byte(payload))
		chBody, _ := json.Marshal(ChallengeRequest{
			Username: "alice", Action: PermRelaySend, Artifact: "art", Reason: "r1",
			PayloadSHA256: hex.EncodeToString(sum[:]),
		})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/challenge", strings.NewReader(string(chBody))))
		if rec.Code != http.StatusOK {
			t.Fatalf("challenge status = %d: %s", rec.Code, rec.Body.String())
		}
		var ch Challenge
		if err := json.Unmarshal(rec.Body.Bytes(), &ch); err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		c1, _, _ := GenerateTOTP(admin.SeedA, now, TOTPDefaultAlgo)
		c2, _, _ := GenerateTOTP(admin.SeedB, now, TOTPDefaultAlgo)
		return ch.ID, c1, c2
	}

	// Tampered payload must fail Double-TOTP digest verification.
	chID, c1, c2 := issueAndCodes(`{"event":"ok"}`)
	tampered, _ := json.Marshal(map[string]any{
		"challenge_id": chID, "username": "alice", "totp1": c1, "totp2": c2,
		"artifact": "art", "reason": "r1", "payload": json.RawMessage(`{"event":"tampered"}`),
	})
	tRec := httptest.NewRecorder()
	h.ServeHTTP(tRec, httptest.NewRequest(http.MethodPost, "/api/v1/relay", strings.NewReader(string(tampered))))
	if tRec.Code != http.StatusUnauthorized {
		t.Fatalf("tampered relay payload status = %d, want 401", tRec.Code)
	}

	// Exact matching payload must succeed.
	chID2, c12, c22 := issueAndCodes(`{"event":"ok"}`)
	good, _ := json.Marshal(map[string]any{
		"challenge_id": chID2, "username": "alice", "totp1": c12, "totp2": c22,
		"artifact": "art", "reason": "r1", "payload": json.RawMessage(`{"event":"ok"}`),
	})
	gRec := httptest.NewRecorder()
	h.ServeHTTP(gRec, httptest.NewRequest(http.MethodPost, "/api/v1/relay", strings.NewReader(string(good))))
	if gRec.Code != http.StatusAccepted {
		t.Fatalf("matching relay payload status = %d, want 202: %s", gRec.Code, gRec.Body.String())
	}
}

func TestPhase4PQICMPHardeningRegressions(t *testing.T) {
	priv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	acl := NewACLPolicy(1)
	admin, err := acl.AddUser("alice", RoleAdmin, []string{"*"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	d, err := NewDashboard(DashboardOptions{PrivateKey: priv, ACL: acl})
	if err != nil {
		t.Fatal(err)
	}
	h := d.Handler()
	srv := httptest.NewServer(h)
	defer srv.Close()
	ctx := context.Background()

	// 1. Register agent in grp-a, then try re-registering with grp-b: Group must stay grp-a.
	_, agPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, agPQPub, _ := GenerateKeyPair()
	if err := RegisterRemoteAgent(ctx, srv.URL, "p4-ag", "h", "linux", "amd64", "grp-a", "https", agPriv, agPQPub, "", "", srv.Client()); err != nil {
		t.Fatalf("register: %v", err)
	}
	if err := RegisterRemoteAgent(ctx, srv.URL, "p4-ag", "h", "linux", "amd64", "grp-b", "https", agPriv, agPQPub, "", "", srv.Client()); err != nil {
		t.Fatalf("re-register: %v", err)
	}
	d.mu.RLock()
	grp := d.agents["p4-ag"].Group
	d.mu.RUnlock()
	if grp != "grp-a" {
		t.Fatalf("re-registration changed agent group from grp-a to %q", grp)
	}

	// 2. ACK for unknown command returns 404; ACK for cancelled/pending_quorum returns 409.
	makeAckBody := func(cmdID string) string {
		ts := time.Now().UTC().Unix()
		msg := ackCanonicalMsg("p4-ag", cmdID, "executed", "ok", ts)
		sig := ed25519.Sign(agPriv, []byte(msg))
		b, _ := json.Marshal(AgentAckRequest{
			AgentID: "p4-ag", CommandID: cmdID, Status: "executed", Detail: "ok",
			Timestamp: ts, SignatureB64: base64.StdEncoding.EncodeToString(sig),
		})
		return string(b)
	}
	unkRec := httptest.NewRecorder()
	h.ServeHTTP(unkRec, httptest.NewRequest(http.MethodPost, "/api/v1/agents/ack", strings.NewReader(makeAckBody("cmd-missing"))))
	if unkRec.Code != http.StatusNotFound {
		t.Fatalf("unknown cmd ack status = %d, want 404", unkRec.Code)
	}
	d.mu.Lock()
	d.commands = append(d.commands, &SeriousCommand{
		CommandID: "cmd-pq", Action: PermCommandQuarantine, Targets: []string{"p4-ag"}, Artifact: "/x",
		Status: "pending_quorum", dispatchedAgents: map[string]bool{}, AgentReceipts: map[string]string{},
	})
	d.mu.Unlock()
	pqRec := httptest.NewRecorder()
	h.ServeHTTP(pqRec, httptest.NewRequest(http.MethodPost, "/api/v1/agents/ack", strings.NewReader(makeAckBody("cmd-pq"))))
	if pqRec.Code != http.StatusConflict {
		t.Fatalf("pending_quorum ack status = %d, want 409", pqRec.Code)
	}

	// 3. Revoked agent and revoked Ed25519 key cannot re-register.
	now := time.Now().UTC()
	chBody, _ := json.Marshal(ChallengeRequest{Username: "alice", Action: PermACLManage, Targets: []string{"p4-ag"}, Artifact: "revoke-agent", Reason: "agent:revoke"})
	chRec := httptest.NewRecorder()
	h.ServeHTTP(chRec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/challenge", strings.NewReader(string(chBody))))
	var ch Challenge
	if err := json.Unmarshal(chRec.Body.Bytes(), &ch); err != nil {
		t.Fatal(err)
	}
	c1, _, _ := GenerateTOTP(admin.SeedA, now, TOTPDefaultAlgo)
	c2, _, _ := GenerateTOTP(admin.SeedB, now, TOTPDefaultAlgo)
	revBody, _ := json.Marshal(map[string]any{"challenge_id": ch.ID, "username": "alice", "totp1": c1, "totp2": c2, "agent_id": "p4-ag"})
	revRec := httptest.NewRecorder()
	h.ServeHTTP(revRec, httptest.NewRequest(http.MethodPost, "/api/v1/agents/revoke", strings.NewReader(string(revBody))))
	if revRec.Code != http.StatusOK {
		t.Fatalf("revoke status = %d: %s", revRec.Code, revRec.Body.String())
	}
	if err := RegisterRemoteAgent(ctx, srv.URL, "p4-ag", "h", "linux", "amd64", "grp-a", "https", agPriv, agPQPub, "", "", srv.Client()); err == nil {
		t.Fatal("revoked agent re-registered")
	}
	if err := RegisterRemoteAgent(ctx, srv.URL, "p4-ag-newid", "h", "linux", "amd64", "grp-a", "https", agPriv, agPQPub, "", "", srv.Client()); err == nil {
		t.Fatal("revoked Ed25519 key re-registered under new agent ID")
	}

	// 4. recordAgentSigLocked fails closed instead of evicting active replay entries.
	d2, _ := NewDashboard(DashboardOptions{PrivateKey: priv})
	d2.mu.Lock()
	tsNow := time.Now().UTC().Unix()
	for i := range maxSeenAgentSigs {
		if !d2.recordAgentSigLocked("sig-"+string(rune(i/128))+"-"+hex.EncodeToString([]byte{byte(i >> 8), byte(i)}), tsNow) {
			t.Fatalf("unexpected reject at %d", i)
		}
	}
	if d2.recordAgentSigLocked("sig-overflow", tsNow) {
		t.Fatal("recordAgentSigLocked evicted an active replay-window entry instead of failing closed")
	}
	d2.mu.Unlock()

	// 5. enroll token POST binds max_uses and ttl_minutes in action digest.
	enrChBody, _ := json.Marshal(ChallengeRequest{
		Username: "alice", Action: PermACLManage, Targets: []string{"grp-a"},
		Artifact: "create-enroll-token", Reason: "enroll:create|max_uses=1|ttl=60",
	})
	enrChRec := httptest.NewRecorder()
	h.ServeHTTP(enrChRec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/challenge", strings.NewReader(string(enrChBody))))
	var enrCh Challenge
	_ = json.Unmarshal(enrChRec.Body.Bytes(), &enrCh)
	tNext := now.Add(30 * time.Second)
	e1, _, _ := GenerateTOTP(admin.SeedA, tNext, TOTPDefaultAlgo)
	e2, _, _ := GenerateTOTP(admin.SeedB, tNext, TOTPDefaultAlgo)
	badEnrBody, _ := json.Marshal(map[string]any{
		"challenge_id": enrCh.ID, "username": "alice", "totp1": e1, "totp2": e2,
		"group": "grp-a", "max_uses": 0, "ttl_minutes": 43200,
	})
	badEnrRec := httptest.NewRecorder()
	h.ServeHTTP(badEnrRec, httptest.NewRequest(http.MethodPost, "/api/v1/enroll-tokens", strings.NewReader(string(badEnrBody))))
	if badEnrRec.Code != http.StatusUnauthorized {
		t.Fatalf("swapped max_uses/ttl_minutes expected 401, got %d: %s", badEnrRec.Code, badEnrRec.Body.String())
	}
}
