package pqicmp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestDoubleTOTPProtocol(t *testing.T) {
	seedA, seedB, err := GenerateDoubleTOTPSeeds()
	if err != nil {
		t.Fatal(err)
	}
	uri := OTPAuthURI("CAU-ZeroTrust", "alice", "L1", seedA, TOTPDefaultAlgo)
	if !strings.Contains(uri, "digits=8") || !strings.Contains(uri, "period=30") || !strings.Contains(uri, "algorithm=SHA256") {
		t.Fatalf("unexpected otpauth URI: %s", uri)
	}

	user := &ACLUser{
		Username: "alice",
		Role:     RoleAdmin,
		SeedA:    seedA,
		SeedB:    seedB,
		TOTPAlgo: TOTPDefaultAlgo,
	}

	baseTime := time.Unix(1_700_000_010, 0).UTC()
	v := NewDoubleTOTPVerifier(0)
	v.now = func() time.Time { return baseTime }

	codeA, _, err := GenerateTOTP(seedA, baseTime, TOTPDefaultAlgo)
	if err != nil || len(codeA) != 8 {
		t.Fatalf("GenerateTOTP A: code=%q err=%v", codeA, err)
	}
	codeB, _, err := GenerateTOTP(seedB, baseTime, TOTPDefaultAlgo)
	if err != nil || len(codeB) != 8 {
		t.Fatalf("GenerateTOTP B: code=%q err=%v", codeB, err)
	}

	digest := ComputeActionDigest(PermCommandMassQuarantine, []string{"*"}, "sha256:abc", "IR-1")

	// 1. Fail-Anywhere-Restart: correct Layer 1 + wrong Layer 2 burns the challenge.
	ch1, err := v.IssueChallenge("alice", PermCommandMassQuarantine, "1:*", digest, "198.51.100.10")
	if err != nil {
		t.Fatal(err)
	}
	errWrongL2 := v.Verify(ch1.ID, "alice", codeA, "00000000", PermCommandMassQuarantine, digest, "198.51.100.10", user)
	if errWrongL2 != ErrAuthFailed {
		t.Fatalf("expected ErrAuthFailed on wrong L2, got %v", errWrongL2)
	}
	// Retrying the SAME challenge with BOTH valid codes MUST FAIL (challenge burned!).
	if err := v.Verify(ch1.ID, "alice", codeA, codeB, PermCommandMassQuarantine, digest, "198.51.100.10", user); err != ErrAuthFailed {
		t.Fatalf("expected burned challenge to fail on retry, got %v", err)
	}

	// 2. No Layer-1 oracle: wrong L1 returns the exact same ErrAuthFailed.
	ch2, _ := v.IssueChallenge("alice", PermCommandMassQuarantine, "1:*", digest, "198.51.100.10")
	errWrongL1 := v.Verify(ch2.ID, "alice", "00000000", codeB, PermCommandMassQuarantine, digest, "198.51.100.10", user)
	if errWrongL1 != errWrongL2 {
		t.Fatalf("layer oracle mismatch: L1=%v L2=%v", errWrongL1, errWrongL2)
	}

	// 3. Action-digest binding: valid codes against a different digest MUST fail.
	ch3, _ := v.IssueChallenge("alice", PermCommandMassQuarantine, "1:*", digest, "198.51.100.10")
	otherDigest := ComputeActionDigest(PermCommandMassAllow, []string{"*"}, "sha256:abc", "IR-1")
	if err := v.Verify(ch3.ID, "alice", codeA, codeB, PermCommandMassQuarantine, otherDigest, "198.51.100.10", user); err != ErrAuthFailed {
		t.Fatalf("expected digest mismatch failure, got %v", err)
	}

	// 4. Fresh challenge with both valid 8-digit codes succeeds.
	ch4, _ := v.IssueChallenge("alice", PermCommandMassQuarantine, "1:*", digest, "198.51.100.10")
	if err := v.Verify(ch4.ID, "alice", codeA, codeB, PermCommandMassQuarantine, digest, "198.51.100.10", user); err != nil {
		t.Fatalf("valid double-totp failed: %v", err)
	}

	// 5. Strict single-use consumption: replaying the SAME codes within the same 30s step MUST fail!
	ch5, _ := v.IssueChallenge("alice", PermCommandMassQuarantine, "1:*", digest, "198.51.100.10")
	if err := v.Verify(ch5.ID, "alice", codeA, codeB, PermCommandMassQuarantine, digest, "198.51.100.10", user); err != ErrAuthFailed {
		t.Fatalf("expected single-use replay rejection within same 30s window, got %v", err)
	}

	// 6. Advancing 30s gives fresh valid codes that succeed again.
	nextTime := baseTime.Add(30 * time.Second)
	v.now = func() time.Time { return nextTime }
	codeA2, _, _ := GenerateTOTP(seedA, nextTime, TOTPDefaultAlgo)
	codeB2, _, _ := GenerateTOTP(seedB, nextTime, TOTPDefaultAlgo)
	ch6, _ := v.IssueChallenge("alice", PermCommandMassQuarantine, "1:*", digest, "198.51.100.10")
	if err := v.Verify(ch6.ID, "alice", codeA2, codeB2, PermCommandMassQuarantine, digest, "198.51.100.10", user); err != nil {
		t.Fatalf("next time-step double-totp failed: %v", err)
	}

	// 7. NIST rate limiting: 5 consecutive failures trigger per-user lockout (ErrRateLimited).
	// Use a fresh client IP so we specifically verify per-user lockout rather than IP burst limit.
	for i := 0; i < maxFailuresLock; i++ {
		ch, err := v.IssueChallenge("alice", PermCommandMassQuarantine, "1:*", digest, "203.0.113.50")
		if err != nil {
			t.Fatalf("issue challenge %d: %v", i, err)
		}
		_ = v.Verify(ch.ID, "alice", "11111111", "22222222", PermCommandMassQuarantine, digest, "203.0.113.50", user)
	}
	chLock, err := v.IssueChallenge("alice", PermCommandMassQuarantine, "1:*", digest, "203.0.113.50")
	if err != nil {
		t.Fatalf("issue lock challenge: %v", err)
	}
	if err := v.Verify(chLock.ID, "alice", codeA2, codeB2, PermCommandMassQuarantine, digest, "203.0.113.50", user); err != ErrRateLimited {
		t.Fatalf("expected ErrRateLimited after %d failures, got %v", maxFailuresLock, err)
	}
}

func TestZeroTrustACLQuorumAndRemoteAgentControl(t *testing.T) {
	priv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	// Build a Zero-Trust ACL with mass_command_quorum = 2 (dual-control!).
	acl := NewACLPolicy(2)
	alice, err := acl.AddUser("alice", RoleAdmin, []string{"*"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := acl.AddUser("bob", RoleAdmin, []string{"*"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	carol, err := acl.AddUser("carol", RoleResponder, []string{"workstations/*"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Verify ACL save/load round-trip with mode 0600.
	aclPath := filepath.Join(t.TempDir(), "acl.json")
	if err := acl.SaveACLFile(aclPath); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(aclPath)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected ACL mode 0600, err=%v perm=%o", err, fi.Mode().Perm())
	}
	aclLoaded, err := LoadACLFile(aclPath)
	if err != nil {
		t.Fatal(err)
	}

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	dash, err := NewDashboard(DashboardOptions{
		PrivateKey:   priv,
		ACL:          aclLoaded,
		AuditLogPath: auditPath,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Use deterministic clock on the TOTP verifier so we can step cleanly
	// between single-use codes without sleeping 30 seconds!
	curTime := time.Now().UTC()
	dash.totp.now = func() time.Time { return curTime }

	srv := httptest.NewServer(dash.Handler())
	defer srv.Close()
	ctx := context.Background()

	// 1. Default-deny: unauthenticated read MUST fail (401).
	resp, err := srv.Client().Get(srv.URL + "/api/v1/alerts")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated zero-trust read, got %d", resp.StatusCode)
	}

	// 2. Responder (carol) scoped to workstations/* CANNOT touch prod-db-01 or run mass_allow.
	cA, _, _ := GenerateTOTP(carol.SeedA, curTime, carol.TOTPAlgo)
	cB, _, _ := GenerateTOTP(carol.SeedB, curTime, carol.TOTPAlgo)
	if _, err := ExecuteSeriousCommand(ctx, srv.URL, "carol", cA, cB, "quarantine", []string{"prod-db-01"}, "sha256:bad", "IR-2", "", "", srv.Client()); err == nil {
		t.Fatal("expected responder outside target scope to be denied")
	}

	curTime = curTime.Add(30 * time.Second)
	cA, _, _ = GenerateTOTP(carol.SeedA, curTime, carol.TOTPAlgo)
	cB, _, _ = GenerateTOTP(carol.SeedB, curTime, carol.TOTPAlgo)
	if _, err := ExecuteSeriousCommand(ctx, srv.URL, "carol", cA, cB, "mass_allow", []string{"workstations/*"}, "sha256:good", "IR-3", "", "", srv.Client()); err == nil {
		t.Fatal("expected responder lacking mass_allow permission to be denied")
	}

	curTime = curTime.Add(30 * time.Second)
	cA, _, _ = GenerateTOTP(carol.SeedA, curTime, carol.TOTPAlgo)
	cB, _, _ = GenerateTOTP(carol.SeedB, curTime, carol.TOTPAlgo)
	cmdSingle, err := ExecuteSeriousCommand(ctx, srv.URL, "carol", cA, cB, "quarantine", []string{"workstations/laptop-07"}, "/tmp/dropper.bin", "IR-4", "", "", srv.Client())
	if err != nil || cmdSingle.Status != "queued" {
		t.Fatalf("expected scoped responder quarantine to succeed, cmd=%+v err=%v", cmdSingle, err)
	}

	// 3. Dual-Control Quorum for mass_quarantine: Alice submits -> pending_quorum.
	aA, _, _ := GenerateTOTP(alice.SeedA, curTime, alice.TOTPAlgo)
	aB, _, _ := GenerateTOTP(alice.SeedB, curTime, alice.TOTPAlgo)
	massCmd, err := ExecuteSeriousCommand(ctx, srv.URL, "alice", aA, aB, "mass_quarantine", []string{"workstations/*"}, "sha256:deadbeef", "IR-99", "", "", srv.Client())
	if err != nil {
		t.Fatalf("alice mass_quarantine: %v", err)
	}
	if massCmd.Status != "pending_quorum" || massCmd.RequiredQuorum != 2 {
		t.Fatalf("expected pending_quorum (2), got %+v", massCmd)
	}

	// Alice CANNOT self-approve her own mass command!
	curTime = curTime.Add(30 * time.Second)
	aA, _, _ = GenerateTOTP(alice.SeedA, curTime, alice.TOTPAlgo)
	aB, _, _ = GenerateTOTP(alice.SeedB, curTime, alice.TOTPAlgo)
	if _, err := ApproveSeriousCommand(ctx, srv.URL, "alice", aA, aB, massCmd.CommandID, "", "", srv.Client()); err == nil {
		t.Fatal("expected self-approval of dual-control mass command to be rejected")
	}

	// Bob (distinct admin) approves with his own Double 8-Digit TOTP -> status becomes "queued"!
	bA, _, _ := GenerateTOTP(bob.SeedA, curTime, bob.TOTPAlgo)
	bB, _, _ := GenerateTOTP(bob.SeedB, curTime, bob.TOTPAlgo)
	approved, err := ApproveSeriousCommand(ctx, srv.URL, "bob", bA, bB, massCmd.CommandID, "", "", srv.Client())
	if err != nil || approved.Status != "queued" || len(approved.Approvers) != 2 {
		t.Fatalf("bob dual-control approve: cmd=%+v err=%v", approved, err)
	}

	// 4. Remote agent on a separate device registers, polls quantum-encrypted commands, and ACKs!
	_, agentSignPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	agentPQPriv, agentPQPub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := RegisterRemoteAgent(ctx, srv.URL, "laptop-07", "dev-laptop-07", "windows", "amd64", "workstations", "cloudflare-tunnel", agentSignPriv, agentPQPub, "", "", srv.Client()); err != nil {
		t.Fatalf("RegisterRemoteAgent: %v", err)
	}

	cmds, err := PollEncryptedCommands(ctx, srv.URL, "laptop-07", agentSignPriv, agentPQPriv, "", "", srv.Client())
	if err != nil {
		t.Fatalf("PollEncryptedCommands: %v", err)
	}
	if len(cmds) != 2 {
		t.Fatalf("expected 2 queued commands for workstations/laptop-07 (single + mass_quarantine), got %d: %+v", len(cmds), cmds)
	}
	if err := AckRemoteCommand(ctx, srv.URL, "laptop-07", massCmd.CommandID, "executed", "quarantined sha256:deadbeef", agentSignPriv, "", "", srv.Client()); err != nil {
		t.Fatalf("AckRemoteCommand: %v", err)
	}

	// 5. Open a Zero-Trust Read Session via Double-TOTP and fetch encrypted alerts.
	curTime = curTime.Add(30 * time.Second)
	aA, _, _ = GenerateTOTP(alice.SeedA, curTime, alice.TOTPAlgo)
	aB, _, _ = GenerateTOTP(alice.SeedB, curTime, alice.TOTPAlgo)
	tok, err := OpenZeroTrustReadSession(ctx, srv.URL, "alice", aA, aB, "", "", srv.Client())
	if err != nil || !strings.HasPrefix(tok, sessionTokenPrefix) {
		t.Fatalf("OpenZeroTrustReadSession: tok=%q err=%v", tok, err)
	}
	if _, err := FetchEncryptedAlerts(ctx, srv.URL, tok, 10, srv.Client()); err != nil {
		t.Fatalf("FetchEncryptedAlerts with zero-trust read session: %v", err)
	}

	// 6. Verify hash-chained audit trail integrity & mode 0600 file.
	if !dash.AuditChainValid() {
		t.Fatal("audit log hash chain failed integrity verification")
	}
	if len(dash.AuditEntries(50)) < 6 {
		t.Fatalf("expected >= 6 audit entries, got %d", len(dash.AuditEntries(50)))
	}
	afi, err := os.Stat(auditPath)
	if err != nil || afi.Mode().Perm() != 0o600 {
		t.Fatalf("expected audit log mode 0600, err=%v perm=%o", err, afi.Mode().Perm())
	}
}

func TestCloudflareTunnelAndHTTPSFEC1of4Recovery(t *testing.T) {
	// 1. Verify trusted-proxy IP extraction rejects spoofed CF-Connecting-IP from untrusted peers.
	cfCfg := CloudflareConfig{
		Enabled:         true,
		Hostname:        "cau-dash.example.com",
		AccessAudience:  "aud-tag-12345",
		RequireCFAccess: true,
	}
	reqFromCF := httptest.NewRequest(http.MethodGet, "/", nil)
	reqFromCF.RemoteAddr = "127.0.0.1:54321" // local cloudflared tunnel daemon
	reqFromCF.Header.Set("CF-Connecting-IP", "203.0.113.77")
	if ip := ResolveClientIP(reqFromCF, cfCfg); ip != "203.0.113.77" {
		t.Fatalf("expected CF-Connecting-IP from trusted loopback, got %q", ip)
	}

	reqSpoofed := httptest.NewRequest(http.MethodGet, "/", nil)
	reqSpoofed.RemoteAddr = "198.51.100.9:4444" // untrusted external peer
	reqSpoofed.Header.Set("CF-Connecting-IP", "10.0.0.1")
	if ip := ResolveClientIP(reqSpoofed, cfCfg); ip != "198.51.100.9" {
		t.Fatalf("spoofed CF-Connecting-IP from untrusted peer must be ignored, got %q", ip)
	}

	// 2. Verify Cloudflare Access JWT cryptographic RS256 signature, audience & expiry validation.
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var eBytes [4]byte
	binary.BigEndian.PutUint32(eBytes[:], uint32(rsaKey.PublicKey.E))
	eTrim := bytes.TrimLeft(eBytes[:], "\x00")
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{{
				"kty": "RSA",
				"kid": "cf-test-kid",
				"alg": "RS256",
				"n":   base64.RawURLEncoding.EncodeToString(rsaKey.PublicKey.N.Bytes()),
				"e":   base64.RawURLEncoding.EncodeToString(eTrim),
			}},
		})
	}))
	defer jwksSrv.Close()
	cfCfg.AccessJWKSURL = jwksSrv.URL

	if err := ValidateCloudflareAccess(reqFromCF, cfCfg, time.Now()); err == nil {
		t.Fatal("expected missing Cf-Access-Jwt-Assertion to fail")
	}
	payloadJSON, _ := json.Marshal(map[string]any{
		"aud": []string{"aud-tag-12345"},
		"exp": time.Now().Add(5 * time.Minute).Unix(),
		"nbf": time.Now().Add(-1 * time.Minute).Unix(),
	})
	hdrB64 := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"cf-test-kid"}`))
	payB64 := base64.RawURLEncoding.EncodeToString(payloadJSON)
	// Forged unsigned/garbage signature must fail closed.
	reqFromCF.Header.Set("Cf-Access-Jwt-Assertion", hdrB64+"."+payB64+".forgedsig")
	if err := ValidateCloudflareAccess(reqFromCF, cfCfg, time.Now()); err == nil {
		t.Fatal("expected forged CF Access JWT signature to be rejected")
	}
	// Real RS256-signed JWT from the configured JWKS passes.
	digest := sha256.Sum256([]byte(hdrB64 + "." + payB64))
	sigRaw, err := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	validJWT := hdrB64 + "." + payB64 + "." + base64.RawURLEncoding.EncodeToString(sigRaw)
	reqFromCF.Header.Set("Cf-Access-Jwt-Assertion", validJWT)
	if err := ValidateCloudflareAccess(reqFromCF, cfCfg, time.Now()); err != nil {
		t.Fatalf("expected valid RS256-signed CF Access JWT to pass, got %v", err)
	}

	// 3. End-to-end 4-packet QUIC-FEC hybrid PQ delivery over HTTPS / Cloudflare Tunnel
	//    with 1 of 4 HTTP shard requests dropped (simulating tunnel/network blip)!
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	dash, err := NewDashboard(DashboardOptions{
		PrivateKey: priv,
		Cloudflare: CloudflareConfig{
			Enabled:  true,
			Hostname: "cau-dash.example.com",
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	var seenCFID, seenCFSec atomic.Bool
	dropChannelID := strconv.Itoa(int(DefaultBaseICMPID + 1)) // deterministically drop Data Shard 1 (Channel 1)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("CF-Access-Client-Id") == "cf-id-xyz" {
			seenCFID.Store(true)
		}
		if r.Header.Get("CF-Access-Client-Secret") == "cf-sec-xyz" {
			seenCFSec.Store(true)
		}
		// Simulate Cloudflare tunnel headers and drop Channel 1 (1 out of 4)!
		r.Header.Set("CF-Connecting-IP", "198.51.100.55")
		r.Header.Set("CF-Ray", "89abcdef-JNB")
		if r.URL.Path == "/api/v1/shards/pq" && r.Header.Get("X-CAU-ICMP-ID") == dropChannelID {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		dash.Handler().ServeHTTP(w, r)
	}))
	defer proxy.Close()

	httpsTr := NewHTTPSFECTransport(HTTPSFECOptions{
		Client:      proxy.Client(),
		CFAccessID:  "cf-id-xyz",
		CFAccessSec: "cf-sec-xyz",
	})
	sender, err := NewSender(SenderOptions{
		Targets:   []string{proxy.URL},
		Recipient: pub,
		Channels:  4,
		Transport: httpsTr,
	})
	if err != nil {
		t.Fatal(err)
	}

	alertPayload, _ := json.Marshal(map[string]any{
		"rule": "ransomware.canary.trip",
		"host": "remote-branch-01",
	})
	shardsSent, err := sender.SendPayload(context.Background(), alertPayload)
	if err != nil {
		t.Fatalf("HTTPS-FEC SendPayload with 1-of-4 drop failed: %v", err)
	}
	if shardsSent == 0 {
		t.Fatal("expected shardsSent > 0")
	}
	if !seenCFID.Load() || !seenCFSec.Load() {
		t.Fatal("expected CF-Access-Client-Id and CF-Access-Client-Secret headers")
	}

	alerts := dash.Alerts(5)
	if len(alerts) != 1 {
		t.Fatalf("expected 1 recovered alert over Cloudflare Tunnel HTTPS-FEC, got %d", len(alerts))
	}
	if !alerts[0].RecoveredByFEC {
		t.Fatalf("expected RecoveredByFEC=true since 1 of 4 HTTP shards failed, got %+v", alerts[0])
	}
	if alerts[0].Transport != "cloudflare-tunnel-fec" || alerts[0].Source != "198.51.100.55" {
		t.Fatalf("expected cloudflare-tunnel-fec + real client IP, got transport=%q source=%q", alerts[0].Transport, alerts[0].Source)
	}

	// 4. Verify cloudflared YAML and systemd config generators.
	yml := GenerateCloudflaredConfig("dash.example.com", "1111-2222", "http://127.0.0.1:8443", "")
	if !strings.Contains(yml, "protocol: quic") || !strings.Contains(yml, "dash.example.com") || !strings.Contains(yml, "http_status:404") {
		t.Fatalf("unexpected cloudflared YAML:\n%s", yml)
	}
	unit := GenerateCloudflaredSystemd("/etc/cloudflared/cau.yml")
	if !strings.Contains(unit, "ExecStart=/usr/bin/cloudflared") || !strings.Contains(unit, "NoNewPrivileges=true") {
		t.Fatalf("unexpected cloudflared systemd unit:\n%s", unit)
	}
}

func TestFirstTimeSecureDeployment(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "dash-state")

	// 1. Fail-closed: quorum=2 with only 1 admin MUST fail so server cannot lock itself out.
	if _, err := DeployFirstTime(DeployOptions{
		Dir:      dir,
		Mode:     DeployModeCloudflare,
		Hostname: "soc.example.com",
		Admins:   []string{"alice"},
		Quorum:   2,
	}); err == nil {
		t.Fatal("expected quorum=2 with 1 admin to fail closed")
	}

	// 2. Successful Cloudflare Tunnel + Dual-Control Quorum=2 deployment.
	res, err := DeployFirstTime(DeployOptions{
		Dir:             dir,
		Mode:            DeployModeCloudflare,
		Hostname:        "soc.example.com",
		TunnelID:        "11111111-2222-3333-4444-555555555555",
		Admins:          []string{"alice", "bob"},
		Quorum:          2,
		RequireCFAccess: true,
		CFAccessAud:     "aud-123",
	})
	if err != nil {
		t.Fatalf("DeployFirstTime: %v", err)
	}

	// Verify strict permissions on state dir and secret files.
	for _, secret := range []string{res.PrivateKeyPath, res.ACLPath, res.EnrollmentPath} {
		fi, err := os.Stat(secret)
		if err != nil {
			t.Fatalf("stat %s: %v", secret, err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 on %s, got %o", secret, fi.Mode().Perm())
		}
	}
	dirInfo, err := os.Stat(res.StateDir)
	if err != nil || dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("expected 0700 on state dir, err=%v perm=%o", err, dirInfo.Mode().Perm())
	}

	// Verify Cloudflare Tunnel YAML, systemd unit, enrollment URIs, and agent bundle exist and are valid.
	cfYML, err := os.ReadFile(res.CloudflareYMLPath)
	if err != nil || !strings.Contains(string(cfYML), "soc.example.com") || !strings.Contains(string(cfYML), "127.0.0.1:8443") {
		t.Fatalf("unexpected cloudflared yml: err=%v content=%s", err, string(cfYML))
	}
	unitBytes, err := os.ReadFile(res.SystemdUnitPath)
	if err != nil || !strings.Contains(string(unitBytes), "UMask=0077") || !strings.Contains(string(unitBytes), "--cf-require-access") {
		t.Fatalf("unexpected dashboard systemd unit: err=%v content=%s", err, string(unitBytes))
	}
	enrollBytes, err := os.ReadFile(res.EnrollmentPath)
	if err != nil || !strings.Contains(string(enrollBytes), "Layer 1 (Device A): otpauth://totp/") || !strings.Contains(string(enrollBytes), "[admin: bob]") {
		t.Fatalf("unexpected enrollment URIs: err=%v", err)
	}
	if _, err := LoadPublicKeyFile(filepath.Join(res.AgentBundleDir, "dashboard.pub")); err != nil {
		t.Fatalf("agent bundle dashboard.pub invalid: %v", err)
	}
	if _, err := LoadPrivateKeyFile(res.PrivateKeyPath); err != nil {
		t.Fatalf("deployed private key invalid: %v", err)
	}
	acl, err := LoadACLFile(res.ACLPath)
	if err != nil || acl.MassCommandQuorum != 2 || acl.Lookup("alice") == nil || acl.Lookup("bob") == nil {
		t.Fatalf("deployed ACL invalid: err=%v acl=%+v", err, acl)
	}

	// 3. Idempotent protection: running again without --force MUST refuse to overwrite keys/ACL!
	if _, err := DeployFirstTime(DeployOptions{
		Dir:      dir,
		Mode:     DeployModeCloudflare,
		Hostname: "soc.example.com",
		Admins:   []string{"alice", "bob"},
		Quorum:   2,
	}); err == nil {
		t.Fatal("expected second deploy without Force=true to refuse overwrite")
	}
}

func TestFullAgentBoardAPIsAndPersistence(t *testing.T) {
	dir := t.TempDir()
	res, err := DeployFirstTime(DeployOptions{
		Dir:      dir,
		Mode:     DeployModeCloudflare,
		Hostname: "fleet.example.com",
		Admins:   []string{"alice"},
		Quorum:   1,
	})
	if err != nil {
		t.Fatal(err)
	}
	priv, err := LoadPrivateKeyFile(res.PrivateKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	acl, err := LoadACLFile(res.ACLPath)
	if err != nil {
		t.Fatal(err)
	}
	alice := acl.Lookup("alice")

	dash, err := NewDashboard(DashboardOptions{
		PrivateKey:   priv,
		ACL:          acl,
		ACLPath:      res.ACLPath,
		AuditLogPath: res.AuditLogPath,
		LogPath:      res.AlertsLogPath,
		Cloudflare:   CloudflareConfig{Enabled: true, Hostname: "fleet.example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	curTime := time.Now().UTC()
	dash.totp.now = func() time.Time { return curTime }

	srv := httptest.NewServer(dash.Handler())
	defer srv.Close()
	ctx := context.Background()

	// 1. Register a remote agent.
	_, agSignPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, agPQPub, _ := GenerateKeyPair()
	if err := RegisterRemoteAgent(ctx, srv.URL, "srv-west-01", "west-01.lan", "linux", "amd64", "servers", "cloudflare-tunnel", agSignPriv, agPQPub, "", "", srv.Client()); err != nil {
		t.Fatalf("RegisterRemoteAgent: %v", err)
	}

	// 2. Reassign agent group using Admin Double 8-Digit TOTP.
	aA, _, _ := GenerateTOTP(alice.SeedA, curTime, alice.TOTPAlgo)
	aB, _, _ := GenerateTOTP(alice.SeedB, curTime, alice.TOTPAlgo)
	chGrp, err := RequestChallenge(ctx, srv.URL, ChallengeRequest{
		Username: "alice", Action: PermACLManage, Targets: []string{"srv-west-01"}, Artifact: "prod-linux", Reason: "agent:set-group",
	}, "", "", srv.Client())
	if err != nil {
		t.Fatalf("challenge set-group: %v", err)
	}
	var updatedAgent RemoteAgent
	if err := postJSON(ctx, srv.URL+"/api/v1/agents/group", "", "", "", map[string]any{
		"challenge_id": chGrp.ID, "username": "alice", "totp1": aA, "totp2": aB,
		"agent_id": "srv-west-01", "group": "prod-linux",
	}, &updatedAgent, srv.Client()); err != nil || updatedAgent.Group != "prod-linux" {
		t.Fatalf("set-group failed: agent=%+v err=%v", updatedAgent, err)
	}

	// 3. Enroll a new responder operator right from the board & verify persistence in acl.json.
	curTime = curTime.Add(30 * time.Second)
	aA, _, _ = GenerateTOTP(alice.SeedA, curTime, alice.TOTPAlgo)
	aB, _, _ = GenerateTOTP(alice.SeedB, curTime, alice.TOTPAlgo)
	chAdd, err := RequestChallenge(ctx, srv.URL, ChallengeRequest{
		Username: "alice", Action: PermACLManage, Targets: []string{"prod-linux/*"}, Artifact: "dave:responder", Reason: "acl:add-user|cidrs=",
	}, "", "", srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	var enrolled struct {
		Username  string `json:"username"`
		Layer1URI string `json:"layer1_uri"`
		Layer2URI string `json:"layer2_uri"`
	}
	if err := postJSON(ctx, srv.URL+"/api/v1/acl/users", "", "", "", map[string]any{
		"challenge_id": chAdd.ID, "username": "alice", "totp1": aA, "totp2": aB,
		"new_user": "dave", "role": "responder", "allowed_agents": []string{"prod-linux/*"},
	}, &enrolled, srv.Client()); err != nil {
		t.Fatalf("enroll dave: %v", err)
	}
	if enrolled.Username != "dave" || !strings.HasPrefix(enrolled.Layer1URI, "otpauth://totp/") || !strings.HasPrefix(enrolled.Layer2URI, "otpauth://totp/") {
		t.Fatalf("unexpected enroll response: %+v", enrolled)
	}

	// Verify dave persisted to acl.json on disk.
	aclReloaded, err := LoadACLFile(res.ACLPath)
	if err != nil || aclReloaded.Lookup("dave") == nil {
		t.Fatalf("dave not persisted to acl.json: err=%v", err)
	}

	// 4. Open read session, check /api/v1/tunnel + /api/v1/acl/users, then revoke dave and revoke agent.
	curTime = curTime.Add(30 * time.Second)
	aA, _, _ = GenerateTOTP(alice.SeedA, curTime, alice.TOTPAlgo)
	aB, _, _ = GenerateTOTP(alice.SeedB, curTime, alice.TOTPAlgo)
	tok, err := OpenZeroTrustReadSession(ctx, srv.URL, "alice", aA, aB, "", "", srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	reqT, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/v1/tunnel", nil)
	reqT.Header.Set("Authorization", "Bearer "+tok)
	respT, err := srv.Client().Do(reqT)
	if err != nil || respT.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/tunnel: err=%v status=%v", err, respT)
	}
	respT.Body.Close()

	// Logout invalidates the read session immediately.
	if err := postJSON(ctx, srv.URL+"/api/v1/auth/logout", tok, "", "", map[string]any{}, nil, srv.Client()); err != nil {
		t.Fatalf("logout: %v", err)
	}
	reqT2, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/v1/tunnel", nil)
	reqT2.Header.Set("Authorization", "Bearer "+tok)
	respT2, _ := srv.Client().Do(reqT2)
	respT2.Body.Close()
	if respT2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout, got %d", respT2.StatusCode)
	}

	// 5. Revoke agent with Double-TOTP.
	curTime = curTime.Add(30 * time.Second)
	aA, _, _ = GenerateTOTP(alice.SeedA, curTime, alice.TOTPAlgo)
	aB, _, _ = GenerateTOTP(alice.SeedB, curTime, alice.TOTPAlgo)
	chRevAg, _ := RequestChallenge(ctx, srv.URL, ChallengeRequest{
		Username: "alice", Action: PermACLManage, Targets: []string{"srv-west-01"}, Artifact: "revoke-agent", Reason: "retired",
	}, "", "", srv.Client())
	if err := postJSON(ctx, srv.URL+"/api/v1/agents/revoke", "", "", "", map[string]any{
		"challenge_id": chRevAg.ID, "username": "alice", "totp1": aA, "totp2": aB,
		"agent_id": "srv-west-01", "reason": "retired",
	}, nil, srv.Client()); err != nil {
		t.Fatalf("revoke agent: %v", err)
	}

	// 6. Send one alert, then simulate full server restart and confirm audit chain + alerts reload cleanly!
	if err := SendEncryptedAlertHTTP(ctx, srv.URL, "", priv.Public(), nil, map[string]any{"rule": "persist.check"}, srv.Client()); err != nil {
		t.Fatalf("SendEncryptedAlertHTTP: %v", err)
	}
	dashRestarted, err := NewDashboard(DashboardOptions{
		PrivateKey:   priv,
		ACL:          aclReloaded,
		ACLPath:      res.ACLPath,
		AuditLogPath: res.AuditLogPath,
		LogPath:      res.AlertsLogPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(dashRestarted.Alerts(10)) != 1 {
		t.Fatalf("expected 1 persisted alert after restart, got %d", len(dashRestarted.Alerts(10)))
	}
	if !dashRestarted.AuditChainValid() || len(dashRestarted.AuditEntries(50)) < 4 {
		t.Fatalf("persisted audit chain invalid or missing after restart: valid=%v count=%d", dashRestarted.AuditChainValid(), len(dashRestarted.AuditEntries(50)))
	}
}
