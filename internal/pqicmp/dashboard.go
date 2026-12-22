package pqicmp

import (
	"bufio"
	"bytes"
	"cmp"
	"container/heap"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/s-b-repo/cau/internal/safefs"
)

const (
	defaultHTTPAddr  = "127.0.0.1:8443"
	defaultMaxAlerts = 1000
	maxHTTPBodyBytes = 2 << 20
	alertsExportAAD  = "cau-dashboard-alerts-v1"
	headerPQPubKey   = "X-CAU-PQ-PubKey"
	fecSchemeName    = "quic-3+1-xor"
	maxCommands      = 1000
	maxAgents        = 4096
	alertQueueSize   = 8
	maxAlertWorkers  = 4
)

// DashboardOptions configures a quantum-encrypted multi-channel ICMP &
// Zero-Trust Management Dashboard (local, LAN, Internet, or Cloudflare Tunnel).
type DashboardOptions struct {
	// PrivateKey is the dashboard's hybrid ML-KEM-1024 + X25519 private key.
	PrivateKey *PrivateKey
	// VerifySender optionally enforces Ed25519 sender authentication on alerts.
	VerifySender ed25519.PublicKey
	// Transport receives multi-channel ICMP Echo (or UDP-wrapped ICMP) frames.
	// Optional if the dashboard receives shards strictly over HTTPS/Cloudflare Tunnel.
	Transport PacketTransport
	// HTTPAddr is the listen address for the web dashboard and quantum-encrypted API
	// (default 127.0.0.1:8443; use 0.0.0.0:8443 for LAN/Internet separate servers).
	HTTPAddr string
	// APIToken optionally requires "Authorization: Bearer <token>" when ACL is nil.
	// When ACL is configured, True Zero-Trust ACL + Double 8-Digit TOTP governs all
	// operator endpoints and APIToken is never accepted for serious commands.
	APIToken string
	// ACL enforces True Zero-Trust deny-by-default permissions and Double 8-Digit
	// TOTP passwordless verification for serious commands (mass_quarantine, mass_allow, etc.).
	ACL *ACLPolicy
	// ACLPath optionally persists live ACL changes (enroll/revoke user) back to disk (mode 0600).
	ACLPath string
	// StatePath optionally persists registered agents, commands, fleet policies,
	// and agent enrollment tokens across restarts (atomic mode 0600 JSON).
	StatePath string
	// TLSCertPath and TLSKeyPath enable native TLS 1.3 HTTPS directly on HTTPAddr
	// (recommended for separate LAN/Internet servers without Cloudflare Tunnel).
	TLSCertPath string
	TLSKeyPath  string
	// RequireEnrollToken enforces Zero-Trust agent onboarding: new agents must
	// present a valid, unexpired enrollment token when calling /api/v1/agents/register.
	RequireEnrollToken bool
	// BootstrapEnrollToken optionally seeds a permanent/initial hashed enrollment
	// secret (e.g. from first-time deployment).
	BootstrapEnrollToken string
	// TOTPSkew sets allowed 30-second clock-skew steps (default 0 = strict window).
	TOTPSkew int
	// AuditLogPath optionally persists the hash-chained zero-trust audit trail (mode 0600).
	AuditLogPath string
	// Cloudflare configures Cloudflare Tunnel trusted-proxy IP extraction & Access checks.
	Cloudflare CloudflareConfig
	// LogPath optionally appends every decrypted AlertRecord as JSONL (mode 0600).
	LogPath string
	// Relay optionally forwards every decrypted alert onward to a second
	// upstream management dashboard over multi-channel PQ-ICMP.
	Relay *MultiChannelSender
	// MaxAlerts bounds the in-memory ring buffer of alerts (default 1000).
	MaxAlerts int
	// ReasmTTL bounds how long incomplete QUIC-FEC messages stay buffered.
	ReasmTTL time.Duration
}

// AlertRecord is one decrypted alert stored and served by the dashboard.
type AlertRecord struct {
	ID             uint64          `json:"id"`
	ReceivedAt     time.Time       `json:"received_at"`
	Source         string          `json:"source"`
	Transport      string          `json:"transport"`
	StreamID       string          `json:"stream_id,omitempty"`
	MessageID      uint32          `json:"message_id,omitempty"`
	RecoveredByFEC bool            `json:"recovered_by_fec"`
	CipherSuite    string          `json:"cipher_suite"`
	Relayed        bool            `json:"relayed,omitempty"`
	Payload        json.RawMessage `json:"payload"`
}

// HealthStatus is returned by GET /api/v1/health.
type HealthStatus struct {
	Status             string          `json:"status"`
	CipherSuite        string          `json:"cipher_suite"`
	FECScheme          string          `json:"fec_scheme"`
	PublicKeySHA256    string          `json:"public_key_sha256"`
	ZeroTrustACL       bool            `json:"zero_trust_acl"`
	AuthScheme         string          `json:"auth_scheme"`
	MassCommandQuorum  int             `json:"mass_command_quorum"`
	CloudflareTunnel   bool            `json:"cloudflare_tunnel"`
	CloudflareHostname string          `json:"cloudflare_hostname,omitempty"`
	TLSEnabled         bool            `json:"tls_enabled"`
	EnrollTokenReq     bool            `json:"enroll_token_required"`
	ActivePolicies     int             `json:"active_policies"`
	AuditChainValid    bool            `json:"audit_chain_valid"`
	ConnectedAgents    int             `json:"connected_agents"`
	PendingCommands    int             `json:"pending_commands"`
	AlertsTotal        uint64          `json:"alerts_total"`
	AlertsBuffered     int             `json:"alerts_buffered"`
	DecryptErrors      uint64          `json:"decrypt_errors"`
	RelayedTotal       uint64          `json:"relayed_total"`
	RelayErrors        uint64          `json:"relay_errors"`
	RelayConfigured    bool            `json:"relay_configured"`
	Reassembly         ReassemblyStats `json:"reassembly"`
}

// Dashboard receives hybrid post-quantum encrypted alerts over multi-channel
// 4-packet QUIC-FEC ICMP or Cloudflare Tunnel HTTPS, enforces True Zero-Trust
// ACL + Double 8-Digit TOTP for serious commands (mass_quarantine, mass_allow,
// etc.), dispatches quantum-encrypted commands to remote agents on separate
// servers, and optionally relays alerts onward to another management dashboard.
type Dashboard struct {
	priv          *PrivateKey
	boardSignPriv ed25519.PrivateKey
	boardSignPub  ed25519.PublicKey
	pubText       []byte
	pubHash       string
	verifySender  ed25519.PublicKey
	transport     PacketTransport
	httpAddr      string
	apiToken      string
	acl           *ACLPolicy
	aclPath       string
	statePath     string
	tlsCertPath   string
	tlsKeyPath    string
	requireEnroll bool
	bootstrapHash string
	totp          *DoubleTOTPVerifier
	rateLimit     *ipRateLimiter
	audit         *AuditLog
	cf            CloudflareConfig
	logPath       string
	relay         *MultiChannelSender
	maxAlerts     int
	reasm         *Reassembler

	mu               sync.RWMutex
	alerts           []AlertRecord
	alertNext        int // next slot in the alert ring
	sessions         map[string]*readSession
	agents           map[string]*RemoteAgent
	revokedAgents    map[string]bool
	revokedAgentKeys map[string]bool
	commands         []*SeriousCommand
	policies         []FleetPolicyEntry
	enrollTokens     []EnrollToken
	seenAgentSigs    map[string]int64
	logMu            sync.Mutex
	nextID           atomic.Uint64
	decryptErrors    atomic.Uint64
	relayedTotal     atomic.Uint64
	relayErrors      atomic.Uint64
}

// NewDashboard constructs a Management Dashboard with validated defaults.
func NewDashboard(opts DashboardOptions) (*Dashboard, error) {
	if opts.PrivateKey == nil || opts.PrivateKey.MLKEM == nil || opts.PrivateKey.X25519 == nil {
		return nil, ErrBadKey
	}
	addr := opts.HTTPAddr
	if addr == "" {
		addr = defaultHTTPAddr
	}
	maxAlerts := opts.MaxAlerts
	if maxAlerts <= 0 {
		maxAlerts = defaultMaxAlerts
	}
	pubText := opts.PrivateKey.Public().MarshalText()
	sum := sha256.Sum256(pubText)
	bootHash := ""
	if strings.TrimSpace(opts.BootstrapEnrollToken) != "" {
		bootHash = hashSecretHex(opts.BootstrapEnrollToken)
	}
	boardSeed := sha256.Sum256(append([]byte("cau-pqicmp-board-ed25519-v1|"), opts.PrivateKey.X25519.Bytes()...))
	boardSignPriv := ed25519.NewKeyFromSeed(boardSeed[:])
	boardSignPub := boardSignPriv.Public().(ed25519.PublicKey)
	d := &Dashboard{
		priv:             opts.PrivateKey,
		boardSignPriv:    boardSignPriv,
		boardSignPub:     boardSignPub,
		pubText:          pubText,
		pubHash:          hex.EncodeToString(sum[:]),
		verifySender:     opts.VerifySender,
		transport:        opts.Transport,
		httpAddr:         addr,
		apiToken:         opts.APIToken,
		acl:              opts.ACL,
		aclPath:          opts.ACLPath,
		statePath:        opts.StatePath,
		tlsCertPath:      opts.TLSCertPath,
		tlsKeyPath:       opts.TLSKeyPath,
		requireEnroll:    opts.RequireEnrollToken || bootHash != "",
		bootstrapHash:    bootHash,
		totp:             NewDoubleTOTPVerifier(opts.TOTPSkew),
		rateLimit:        newIPRateLimiter(300, time.Minute),
		audit:            NewAuditLog(opts.AuditLogPath, 4000),
		cf:               opts.Cloudflare,
		logPath:          opts.LogPath,
		relay:            opts.Relay,
		maxAlerts:        maxAlerts,
		reasm:            NewReassembler(opts.ReasmTTL),
		alerts:           make([]AlertRecord, 0, min(maxAlerts, 64)),
		sessions:         map[string]*readSession{},
		agents:           map[string]*RemoteAgent{},
		revokedAgents:    map[string]bool{},
		revokedAgentKeys: map[string]bool{},
		commands:         make([]*SeriousCommand, 0, 32),
		policies:         make([]FleetPolicyEntry, 0, 16),
		enrollTokens:     make([]EnrollToken, 0, 8),
		seenAgentSigs:    map[string]int64{},
	}
	if d.logPath != "" {
		d.loadExistingAlerts()
	}
	if d.statePath != "" {
		d.loadExistingState()
	}
	return d, nil
}

// alertHistory retains the newest IDs when concurrent relay attempts append
// to the log in a different order than the alerts were received.
type alertHistory []AlertRecord

func (h alertHistory) Len() int           { return len(h) }
func (h alertHistory) Less(i, j int) bool { return h[i].ID < h[j].ID }
func (h alertHistory) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *alertHistory) Push(v any)        { *h = append(*h, v.(AlertRecord)) }
func (h *alertHistory) Pop() any {
	last := len(*h) - 1
	rec := (*h)[last]
	(*h)[last] = AlertRecord{}
	*h = (*h)[:last]
	return rec
}

// BoardSignPubKey returns the dashboard's Ed25519 identity public key used
// to sign command-poll responses so MITM relays cannot forge sealed commands.
func (d *Dashboard) BoardSignPubKey() ed25519.PublicKey {
	return append(ed25519.PublicKey(nil), d.boardSignPub...)
}

func (d *Dashboard) loadExistingAlerts() {
	f, _, err := safefs.OpenNoFollow(d.logPath)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	// Quoting a plaintext string as JSON can expand each byte to six bytes.
	sc.Buffer(make([]byte, 64<<10), 6*maxEnvelopeBytes+4096)
	recent := alertHistory(d.alerts)
	var maxID uint64
	for sc.Scan() {
		var rec AlertRecord
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil { // audit:ok keep valid log records after a malformed line
			continue
		}
		maxID = max(maxID, rec.ID)
		if len(recent) < d.maxAlerts {
			heap.Push(&recent, rec)
		} else if rec.ID > recent[0].ID {
			recent[0] = rec
			heap.Fix(&recent, 0)
		}
	}
	_ = sc.Err() // audit:ok best-effort reload of existing alert log; keep parsed prefix on truncated tail
	slices.SortFunc(recent, func(a, b AlertRecord) int { return cmp.Compare(a.ID, b.ID) })
	d.alerts = recent
	d.alertNext = len(recent) % d.maxAlerts
	d.nextID.Store(maxID)
}

type alertEnvelope struct {
	source    string
	streamID  uint64
	messageID uint32
	sealed    []byte
	recovered bool
}

type storedAlert struct {
	record AlertRecord
	slot   int
}

// ServeICMP reassembles frames on the receiver and gives complete envelopes to
// bounded workers so decryption and disk writes can overlap packet reads.
func (d *Dashboard) ServeICMP(ctx context.Context) error {
	if d.transport == nil {
		return errors.New("pqicmp: dashboard has no ICMP transport configured")
	}
	envelopes := make(chan alertEnvelope, alertQueueSize)
	var workers, relayWorker sync.WaitGroup
	var relay chan storedAlert
	if d.relay != nil {
		relay = make(chan storedAlert, alertQueueSize)
		relayWorker.Add(1)
		go func() {
			defer relayWorker.Done()
			for alert := range relay {
				d.relayAlert(ctx, alert)
			}
		}()
	}
	for range min(runtime.GOMAXPROCS(0), maxAlertWorkers) {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for envelope := range envelopes {
				rec, err := d.openAlertEnvelope(envelope, "pq-icmp")
				if err != nil { // audit:ok openAlertEnvelope counts rejected envelopes through openAlert
					continue
				}
				alert := d.storeAlert(rec, relay == nil)
				if relay != nil {
					select {
					case relay <- alert:
					case <-ctx.Done():
						// Finish the local log even if the relay was interrupted.
						d.relayErrors.Add(1)
						d.logAlert(alert.record)
					}
				}
			}
		}()
	}
	defer func() {
		close(envelopes)
		workers.Wait()
		if relay != nil {
			close(relay)
			relayWorker.Wait()
		}
	}()
	retry := time.NewTimer(50 * time.Millisecond)
	retry.Stop()
	defer retry.Stop()
	for ctx.Err() == nil {
		from, _, _, payload, err := d.transport.RecvEcho(ctx)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) || errors.Is(err, context.Canceled) {
				return nil
			}
			retry.Reset(50 * time.Millisecond)
			select {
			case <-ctx.Done():
				return nil
			case <-retry.C:
			}
			continue
		}
		if envelope, ok := d.reassembleAlert(from, payload); ok {
			select {
			case envelopes <- envelope:
			case <-ctx.Done():
				return nil
			}
		}
	}
	return nil
}

func (d *Dashboard) reassembleAlert(source string, payload []byte) (alertEnvelope, bool) {
	streamID, msgID, sealed, recovered, complete, err := d.reasm.FeedRaw(payload)
	return alertEnvelope{source, streamID, msgID, sealed, recovered}, err == nil && complete
}

func (d *Dashboard) openAlert(aad, sealed []byte) ([]byte, error) {
	plain, err := Open(d.priv, d.verifySender, aad, sealed)
	if err != nil {
		d.decryptErrors.Add(1)
	}
	return plain, err
}

func (d *Dashboard) openAlertEnvelope(envelope alertEnvelope, transport string) (AlertRecord, error) {
	var aad [12]byte
	binary.BigEndian.PutUint64(aad[0:8], envelope.streamID)
	binary.BigEndian.PutUint32(aad[8:12], envelope.messageID)
	plain, err := d.openAlert(aad[:], envelope.sealed)
	if err != nil {
		return AlertRecord{}, err
	}
	return newAlert(envelope.source, transport, formatStreamID(envelope.streamID), envelope.messageID, envelope.recovered, plain), nil
}

func (d *Dashboard) ingestShardPayload(ctx context.Context, source, transport string, payload []byte) bool {
	envelope, complete := d.reassembleAlert(source, payload)
	if !complete {
		return false
	}
	rec, err := d.openAlertEnvelope(envelope, transport)
	if err != nil { // audit:ok delivered=false is the shard API's rejection result, and openAlert counts the error
		return false
	}
	d.recordAndRelay(ctx, rec)
	return true
}

// IngestPQEnvelope decrypts a single hybrid post-quantum envelope (e.g. from
// POST /api/v1/alerts/pq), records it, and relays it if configured.
func (d *Dashboard) IngestPQEnvelope(ctx context.Context, source string, aad, sealed []byte) (AlertRecord, error) {
	plain, err := d.openAlert(aad, sealed)
	if err != nil {
		return AlertRecord{}, err
	}
	return d.recordAndRelay(ctx, newAlert(source, "pq-http", "", 0, false, plain)), nil
}

func newAlert(source, transport, streamID string, msgID uint32, recovered bool, plain []byte) AlertRecord {
	var raw json.RawMessage
	if json.Valid(plain) {
		raw = json.RawMessage(plain)
	} else {
		quoted, err := json.Marshal(string(plain))
		if err != nil {
			raw = json.RawMessage(`""`)
		} else {
			raw = quoted
		}
	}

	return AlertRecord{
		ReceivedAt:     time.Now().UTC(),
		Source:         source,
		Transport:      transport,
		StreamID:       streamID,
		MessageID:      msgID,
		RecoveredByFEC: recovered,
		CipherSuite:    CipherSuite,
		Payload:        raw,
	}
}

func (d *Dashboard) recordAndRelay(ctx context.Context, rec AlertRecord) AlertRecord {
	alert := d.storeAlert(rec, d.relay == nil)
	if d.relay != nil {
		return d.relayAlert(ctx, alert)
	}
	return alert.record
}

func (d *Dashboard) storeAlert(rec AlertRecord, persist bool) storedAlert {
	d.logMu.Lock()
	defer d.logMu.Unlock()
	rec.ID = d.nextID.Add(1)
	if persist {
		d.appendLog(rec)
	}
	d.mu.Lock()
	slot := d.alertNext
	if len(d.alerts) < d.maxAlerts {
		d.alerts = append(d.alerts, rec)
	} else {
		d.alerts[slot] = rec
	}
	d.alertNext = (slot + 1) % d.maxAlerts
	d.mu.Unlock()
	return storedAlert{record: rec, slot: slot}
}

func (d *Dashboard) relayAlert(ctx context.Context, alert storedAlert) AlertRecord {
	rec := alert.record
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	err := rctx.Err()
	if err == nil {
		_, err = d.relay.SendPayload(rctx, rec.Payload)
	}
	cancel()
	if err != nil {
		d.relayErrors.Add(1)
	} else {
		rec.Relayed = true
		d.mu.Lock()
		if d.alerts[alert.slot].ID == rec.ID {
			d.alerts[alert.slot].Relayed = true
		}
		d.mu.Unlock()
		d.relayedTotal.Add(1)
	}
	d.logAlert(rec)
	return rec
}

func (d *Dashboard) logAlert(rec AlertRecord) {
	if d.logPath == "" {
		return
	}
	d.logMu.Lock()
	defer d.logMu.Unlock()
	d.appendLog(rec)
}

// appendLog writes one record under logMu.
func (d *Dashboard) appendLog(rec AlertRecord) {
	if d.logPath == "" {
		return
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return
	}
	line = append(line, '\n')
	_ = appendFileNoFollow(d.logPath, line)
}

// Alerts returns up to limit most recent alerts (newest first).
func (d *Dashboard) Alerts(limit int) []AlertRecord {
	d.mu.RLock()
	defer d.mu.RUnlock()
	n := len(d.alerts)
	if limit <= 0 || limit > n {
		limit = n
	}
	out := make([]AlertRecord, 0, limit)
	for i := range limit {
		out = append(out, d.alerts[(d.alertNext+n-1-i)%n])
	}
	return out
}

// AuditEntries returns the latest hash-chained zero-trust audit records.
func (d *Dashboard) AuditEntries(limit int) []AuditEntry {
	return d.audit.Entries(limit)
}

// AuditChainValid verifies the cryptographic integrity of the audit hash chain.
func (d *Dashboard) AuditChainValid() bool {
	return d.audit.VerifyChain()
}

// Health returns a snapshot of cryptographic, FEC, multi-channel, zero-trust,
// Cloudflare Tunnel, and alert telemetry.
func (d *Dashboard) Health() HealthStatus {
	d.mu.RLock()
	buffered := len(d.alerts)
	agentCount := len(d.agents)
	policyCount := len(d.policies)
	pendingCmds := 0
	for _, c := range d.commands {
		if c.Status == "pending_quorum" || c.Status == "queued" {
			pendingCmds++
		}
	}
	d.mu.RUnlock()

	quorum := 1
	if d.acl != nil {
		quorum = d.acl.MassCommandQuorum
	}
	return HealthStatus{
		Status:             "ok",
		CipherSuite:        CipherSuite,
		FECScheme:          fecSchemeName,
		PublicKeySHA256:    d.pubHash,
		ZeroTrustACL:       d.acl != nil,
		AuthScheme:         "double-8digit-totp-passwordless-fail-anywhere-restart",
		MassCommandQuorum:  quorum,
		CloudflareTunnel:   d.cf.Enabled,
		CloudflareHostname: d.cf.Hostname,
		TLSEnabled:         d.tlsCertPath != "" && d.tlsKeyPath != "",
		EnrollTokenReq:     d.requireEnroll,
		ActivePolicies:     policyCount,
		AuditChainValid:    d.audit.VerifyChain(),
		ConnectedAgents:    agentCount,
		PendingCommands:    pendingCmds,
		AlertsTotal:        d.nextID.Load(),
		AlertsBuffered:     buffered,
		DecryptErrors:      d.decryptErrors.Load(),
		RelayedTotal:       d.relayedTotal.Load(),
		RelayErrors:        d.relayErrors.Load(),
		RelayConfigured:    d.relay != nil,
		Reassembly:         d.reasm.Stats(),
	}
}

// Handler returns the HTTP handler for the Management Dashboard UI,
// quantum-encrypted alert API, remote-agent control plane, and Zero-Trust
// Double 8-Digit TOTP command endpoints.
func (d *Dashboard) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", d.handleIndex)
	mux.HandleFunc("/dashboard.js", d.handleDashboardJS)
	mux.HandleFunc("/api/v1/pubkey", d.handlePubKey)

	// Zero-Trust Double 8-Digit TOTP authentication endpoints.
	mux.HandleFunc("/api/v1/auth/challenge", d.handleChallenge)
	mux.HandleFunc("/api/v1/auth/session", d.handleCreateSession)
	mux.HandleFunc("/api/v1/auth/logout", d.handleLogout)

	// Operator & Agent Management endpoints (ACL-gated when ACL is configured).
	mux.HandleFunc("/api/v1/health", d.withReadAuth(PermHealthRead, d.handleHealth))
	mux.HandleFunc("/api/v1/tunnel", d.withReadAuth(PermHealthRead, d.handleTunnelInfo))
	mux.HandleFunc("/api/v1/alerts", d.withReadAuth(PermAlertsRead, d.handleAlerts))
	mux.HandleFunc("/api/v1/agents", d.withReadAuth(PermAgentsRead, d.handleListAgents))
	mux.HandleFunc("/api/v1/agents/group", d.handleAgentSetGroup)
	mux.HandleFunc("/api/v1/agents/status", d.handleAgentSetStatus)
	mux.HandleFunc("/api/v1/agents/revoke", d.handleAgentRevoke)
	mux.HandleFunc("/api/v1/commands", d.handleCommands)
	mux.HandleFunc("/api/v1/commands/approve", d.handleApproveCommand)
	mux.HandleFunc("/api/v1/commands/cancel", d.handleCancelCommand)
	mux.HandleFunc("/api/v1/policies", d.handlePolicies)
	mux.HandleFunc("/api/v1/policies/delete", d.handleDeletePolicy)
	mux.HandleFunc("/api/v1/enroll-tokens", d.handleEnrollTokens)
	mux.HandleFunc("/api/v1/enroll-tokens/revoke", d.handleRevokeEnrollToken)
	mux.HandleFunc("/api/v1/acl/users", d.handleACLUsers)
	mux.HandleFunc("/api/v1/acl/revoke", d.handleACLRevoke)
	mux.HandleFunc("/api/v1/audit", d.withReadAuth(PermAuditRead, d.handleAudit))

	// Agent / upstream ingestion endpoints (protected by ML-KEM-1024+X25519
	// decryption and/or Ed25519 agent signatures, usable over LAN, Internet,
	// or Cloudflare Tunnel).
	mux.HandleFunc("/api/v1/alerts/pq", d.withIngestAuth(d.handleIngestPQ))
	mux.HandleFunc("/api/v1/shards/pq", d.withIngestAuth(d.handleIngestShard))
	mux.HandleFunc("/api/v1/agents/register", d.handleAgentRegister)
	mux.HandleFunc("/api/v1/agents/poll", d.handleAgentPoll)
	mux.HandleFunc("/api/v1/agents/ack", d.handleAgentAck)
	mux.HandleFunc("/api/v1/relay", d.handleRelaySend)

	tlsActive := d.tlsCertPath != "" && d.tlsKeyPath != ""
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		if tlsActive || d.cf.Enabled {
			w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}

		ip := ResolveClientIP(r, d.cf)
		if !d.rateLimit.Allow(ip, time.Now()) {
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate limit exceeded"})
			return
		}
		if err := checkSameOrigin(r, d.cf); err != nil {
			d.audit.Record("anonymous", ip, "http:csrf", nil, "", "", "deny", err.Error())
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "cross-origin request rejected"})
			return
		}
		if err := ValidateCloudflareAccess(r, d.cf, time.Now()); err != nil {
			d.audit.Record("anonymous", ip, "cf:access", nil, "", "", "deny", err.Error())
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "cloudflare access verification failed"})
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// ServeHTTP listens on HTTPAddr until ctx is cancelled. When TLSCertPath and
// TLSKeyPath are configured, it serves native TLS 1.3 HTTPS.
func (d *Dashboard) ServeHTTP(ctx context.Context) error {
	ln, err := net.Listen("tcp", d.httpAddr)
	if err != nil {
		return fmt.Errorf("pqicmp: listen dashboard http %s: %w", d.httpAddr, err)
	}
	if d.tlsCertPath != "" && d.tlsKeyPath != "" {
		tcfg, err := HardenedTLSConfig(d.tlsCertPath, d.tlsKeyPath)
		if err != nil {
			_ = ln.Close()
			return err
		}
		ln = tls.NewListener(ln, tcfg)
	}
	return d.ServeHTTPListener(ctx, ln)
}

// ServeHTTPListener serves the dashboard on an existing net.Listener until ctx cancels.
func (d *Dashboard) ServeHTTPListener(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           d.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ln)
	}()
	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second) // audit:ok graceful http shutdown after parent ctx cancel
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		return nil
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

// Run starts both the multi-channel ICMP receiver (when Transport is set) and
// the HTTP management dashboard concurrently until ctx is cancelled.
func (d *Dashboard) Run(ctx context.Context) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup
	errCh := make(chan error, 2)

	if d.transport != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := d.ServeICMP(runCtx); err != nil {
				errCh <- err
				cancel()
			}
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := d.ServeHTTP(runCtx); err != nil {
			errCh <- err
			cancel()
		}
	}()

	wg.Wait()
	select {
	case err := <-errCh:
		return err
	default:
		return nil
	}
}

// withReadAuth enforces Zero-Trust ACL (when d.acl != nil) using a short-lived,
// IP-bound Double-TOTP read session; falls back to APIToken only when no ACL
// policy is configured (never for serious commands!).
func (d *Dashboard) withReadAuth(perm string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		clientIP := ResolveClientIP(r, d.cf)
		if d.acl != nil {
			sess, ok := d.lookupReadSession(r, clientIP)
			if !ok {
				d.audit.Record("anonymous", clientIP, perm, nil, "", "", "deny", "no valid zero-trust read session")
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "zero-trust double-totp read session required"})
				return
			}
			if _, err := d.acl.Authorize(sess.Username, perm, nil, clientIP, time.Now().UTC()); err != nil {
				d.audit.Record(sess.Username, clientIP, perm, nil, "", "", "deny", err.Error())
				writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
				return
			}
			next(w, r)
			return
		}
		if d.apiToken != "" {
			auth := r.Header.Get("Authorization")
			got, ok := strings.CutPrefix(auth, "Bearer ")
			if !ok || subtle.ConstantTimeCompare([]byte(got), []byte(d.apiToken)) != 1 {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}
		}
		next(w, r)
	}
}

// withIngestAuth checks optional APIToken for agent alert ingestion; the
// payload itself is ALWAYS authenticated by ML-KEM-1024+X25519+AES-256-GCM
// (and optional Ed25519 VerifySender).
func (d *Dashboard) withIngestAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if d.apiToken != "" {
			auth := r.Header.Get("Authorization")
			got, ok := strings.CutPrefix(auth, "Bearer ")
			if !ok || subtle.ConstantTimeCompare([]byte(got), []byte(d.apiToken)) != 1 {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}
		}
		next(w, r)
	}
}

func (d *Dashboard) lookupReadSession(r *http.Request, clientIP string) (*readSession, bool) {
	auth := r.Header.Get("Authorization")
	tok, ok := strings.CutPrefix(auth, "Bearer ")
	if !ok || !strings.HasPrefix(tok, sessionTokenPrefix) {
		return nil, false
	}
	now := time.Now().UTC()
	d.mu.Lock()
	defer d.mu.Unlock()
	sess, exists := d.sessions[tok]
	if !exists {
		return nil, false
	}
	if now.After(sess.ExpiresAt) || !constantTimeTokenMatch(sess.ClientIP, clientIP) {
		delete(d.sessions, tok)
		return nil, false
	}
	cp := *sess
	return &cp, true
}

func (d *Dashboard) handleChallenge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if d.acl == nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "zero-trust ACL policy is not configured on this dashboard"})
		return
	}
	body := http.MaxBytesReader(w, r.Body, 64<<10)
	defer body.Close()

	var req ChallengeRequest
	if err := json.NewDecoder(body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json body"})
		return
	}
	if strings.TrimSpace(req.Username) == "" || strings.TrimSpace(req.Action) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "username and action are required"})
		return
	}

	action := strings.TrimSpace(req.Action)
	digest := ""
	targetScope := ""
	switch action {
	case "session:read":
		digest = ComputeActionDigest("session:read", nil, req.Username, "")
	case "command:approve":
		if strings.TrimSpace(req.CommandID) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "command_id is required for command:approve"})
			return
		}
		digest = ComputeActionDigest("command:approve", nil, req.CommandID, "")
		targetScope = req.CommandID
	case "command:cancel":
		if strings.TrimSpace(req.CommandID) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "command_id is required for command:cancel"})
			return
		}
		digest = ComputeActionDigest("command:cancel", nil, req.CommandID, req.Reason)
		targetScope = req.CommandID
	case PermRelaySend:
		sumHex := strings.ToLower(strings.TrimSpace(req.PayloadSHA256))
		if raw, err := hex.DecodeString(sumHex); err != nil || len(raw) != sha256.Size {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "payload_sha256 (64-char hex) is required for relay:send"})
			return
		}
		digest = ComputeActionDigest(PermRelaySend, nil, req.Artifact+"|sha256:"+sumHex, req.Reason)
	case PermACLManage:
		digest = ComputeActionDigest(PermACLManage, req.Targets, req.Artifact, req.Reason)
		targetScope = formatTargetsScope(req.Targets)
	default:
		perm, err := CommandPermission(action)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		action = perm
		digest = ComputeActionDigest(perm, req.Targets, req.Artifact, req.Reason)
		targetScope = formatTargetsScope(req.Targets)
	}

	clientIP := ResolveClientIP(r, d.cf)
	ch, err := d.totp.IssueChallenge(req.Username, action, targetScope, digest, clientIP)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, ErrRateLimited) {
			status = http.StatusTooManyRequests
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, ch)
}

func (d *Dashboard) handleCreateSession(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if d.acl == nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "zero-trust ACL policy is not configured"})
		return
	}
	body := http.MaxBytesReader(w, r.Body, 64<<10)
	defer body.Close()

	var req SessionRequest
	if err := json.NewDecoder(body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json body"})
		return
	}
	clientIP := ResolveClientIP(r, d.cf)
	now := time.Now().UTC()
	digest := ComputeActionDigest("session:read", nil, req.Username, "")
	user := d.acl.Lookup(req.Username)

	if err := d.totp.Verify(req.ChallengeID, req.Username, req.TOTP1, req.TOTP2, "session:read", digest, clientIP, user); err != nil {
		d.audit.Record(req.Username, clientIP, "session:read", nil, "", req.ChallengeID, "deny", err.Error())
		status := http.StatusUnauthorized
		if errors.Is(err, ErrRateLimited) {
			status = http.StatusTooManyRequests
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	if !ipAllowed(clientIP, user.AllowedCIDRs) {
		d.audit.Record(user.Username, clientIP, "session:read", nil, "", req.ChallengeID, "deny", "source IP outside allowed CIDRs")
		writeJSON(w, http.StatusForbidden, map[string]string{"error": ErrACLDenied.Error()})
		return
	}

	rawTok, err := randomHexID(32)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "generate session token"})
		return
	}
	tok := sessionTokenPrefix + rawTok
	exp := now.Add(time.Duration(d.acl.ReadSessionTTLSec) * time.Second)

	d.mu.Lock()
	for k, s := range d.sessions {
		if now.After(s.ExpiresAt) {
			delete(d.sessions, k)
		}
	}
	d.sessions[tok] = &readSession{
		Token:     tok,
		Username:  user.Username,
		ClientIP:  clientIP,
		ExpiresAt: exp,
	}
	d.mu.Unlock()

	d.audit.Record(user.Username, clientIP, "session:read", nil, "", req.ChallengeID, "allow", "read-only double-totp session issued")
	writeJSON(w, http.StatusOK, map[string]any{
		"token":      tok,
		"username":   user.Username,
		"role":       user.Role,
		"expires_at": exp,
		"scope":      "read-only (serious commands always require fresh double-totp)",
	})
}

func (d *Dashboard) handleCommands(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		d.withReadAuth(PermAgentsRead, d.handleListCommands)(w, r)
	case http.MethodPost:
		d.handleSubmitSeriousCommand(w, r)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (d *Dashboard) handleListCommands(w http.ResponseWriter, r *http.Request) {
	d.mu.RLock()
	out := make([]SeriousCommand, 0, len(d.commands))
	for i := len(d.commands) - 1; i >= 0; i-- {
		out = append(out, *d.commands[i])
	}
	d.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{"count": len(out), "commands": out})
}

func (d *Dashboard) handleSubmitSeriousCommand(w http.ResponseWriter, r *http.Request) {
	clientIP := ResolveClientIP(r, d.cf)
	if d.acl == nil {
		d.audit.Record("anonymous", clientIP, "command:submit", nil, "", "", "deny", "no zero-trust ACL policy loaded")
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "zero-trust ACL policy is required for serious commands"})
		return
	}
	body := http.MaxBytesReader(w, r.Body, 256<<10)
	defer body.Close()

	var req SeriousCommandRequest
	if err := json.NewDecoder(body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json body"})
		return
	}
	perm, err := CommandPermission(req.Action)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if len(req.Targets) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "at least one target agent or group is required"})
		return
	}
	if strings.TrimSpace(req.Artifact) == "" || strings.TrimSpace(req.Reason) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "artifact and reason are required for serious commands"})
		return
	}

	now := time.Now().UTC()
	digest := ComputeActionDigest(perm, req.Targets, req.Artifact, req.Reason)

	// 1. Always verify Double 8-Digit TOTP FIRST (burns challenge unconditionally
	// on ANY failure — Fail-Anywhere-Restart — without leaking ACL/layer state).
	user := d.acl.Lookup(req.Username)
	if err := d.totp.Verify(req.ChallengeID, req.Username, req.TOTP1, req.TOTP2, perm, digest, clientIP, user); err != nil {
		d.audit.Record(req.Username, clientIP, perm, req.Targets, "", req.ChallengeID, "deny", err.Error())
		status := http.StatusUnauthorized
		if errors.Is(err, ErrRateLimited) {
			status = http.StatusTooManyRequests
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}

	// 2. Enforce Zero-Trust ACL (active principal, CIDR, permission, every target).
	if _, err := d.acl.Authorize(req.Username, perm, req.Targets, clientIP, now); err != nil {
		d.audit.Record(req.Username, clientIP, perm, req.Targets, "", req.ChallengeID, "deny", err.Error())
		writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
		return
	}

	cmdID, err := randomHexID(12)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "generate command id"})
		return
	}

	quorum := 1
	status := "queued"
	if MassActions[perm] && d.acl.MassCommandQuorum >= 2 {
		quorum = d.acl.MassCommandQuorum
		status = "pending_quorum"
	}

	cmd := &SeriousCommand{
		CommandID:        "cmd-" + cmdID,
		Action:           perm,
		Targets:          append([]string(nil), req.Targets...),
		Artifact:         strings.TrimSpace(req.Artifact),
		Reason:           strings.TrimSpace(req.Reason),
		ActionDigest:     digest,
		RequestedBy:      user.Username,
		Approvers:        []string{user.Username},
		RequiredQuorum:   quorum,
		Status:           status,
		CreatedAt:        now,
		AgentReceipts:    map[string]string{},
		dispatchedAgents: map[string]bool{},
	}

	d.mu.Lock()
	if len(d.commands) >= maxCommands {
		evictIdx := -1
		for i, c := range d.commands {
			if c.Status == "completed" || c.Status == "cancelled" || c.Status == "failed" || c.Status == "partial" {
				evictIdx = i
				break
			}
		}
		if evictIdx < 0 {
			d.mu.Unlock()
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "command queue full (no terminal commands to evict)"})
			return
		}
		d.commands = append(d.commands[:evictIdx], d.commands[evictIdx+1:]...)
	}
	d.commands = append(d.commands, cmd)
	if serr := d.saveStateLocked(); serr != nil {
		d.commands = d.commands[:len(d.commands)-1] // audit:ok rollback of append on line above
		d.mu.Unlock()
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "persist state failed"})
		return
	}
	d.mu.Unlock()

	d.audit.Record(user.Username, clientIP, perm, req.Targets, cmd.CommandID, req.ChallengeID, "allow", "status="+status+" reason="+cmd.Reason)
	writeJSON(w, http.StatusAccepted, cmd)
}

func (d *Dashboard) handleApproveCommand(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	clientIP := ResolveClientIP(r, d.cf)
	if d.acl == nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "zero-trust ACL policy is required"})
		return
	}
	body := http.MaxBytesReader(w, r.Body, 64<<10)
	defer body.Close()

	var req ApproveCommandRequest
	if err := json.NewDecoder(body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json body"})
		return
	}

	now := time.Now().UTC()
	digest := ComputeActionDigest("command:approve", nil, req.CommandID, "")
	user := d.acl.Lookup(req.Username)
	if err := d.totp.Verify(req.ChallengeID, req.Username, req.TOTP1, req.TOTP2, "command:approve", digest, clientIP, user); err != nil {
		d.audit.Record(req.Username, clientIP, "command:approve", nil, req.CommandID, req.ChallengeID, "deny", err.Error())
		status := http.StatusUnauthorized
		if errors.Is(err, ErrRateLimited) {
			status = http.StatusTooManyRequests
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}

	d.mu.Lock()
	var targetCmd *SeriousCommand
	for _, c := range d.commands {
		if c.CommandID == req.CommandID {
			targetCmd = c
			break
		}
	}
	if targetCmd == nil {
		d.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "command not found"})
		return
	}
	if targetCmd.Status != "pending_quorum" {
		cp := *targetCmd
		d.mu.Unlock()
		writeJSON(w, http.StatusConflict, map[string]any{"error": "command is not awaiting quorum", "command": cp})
		return
	}
	if slices.Contains(targetCmd.Approvers, user.Username) {
		d.mu.Unlock()
		d.audit.Record(user.Username, clientIP, "command:approve", targetCmd.Targets, targetCmd.CommandID, req.ChallengeID, "deny", "dual-control requires a second distinct approver")
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "dual-control quorum requires a different authorized admin"})
		return
	}
	if _, err := d.acl.Authorize(user.Username, targetCmd.Action, targetCmd.Targets, clientIP, now); err != nil {
		d.mu.Unlock()
		d.audit.Record(user.Username, clientIP, "command:approve", targetCmd.Targets, targetCmd.CommandID, req.ChallengeID, "deny", err.Error())
		writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
		return
	}

	prevApprovers := append([]string(nil), targetCmd.Approvers...)
	prevStatus := targetCmd.Status
	targetCmd.Approvers = append(targetCmd.Approvers, user.Username)
	if len(targetCmd.Approvers) >= targetCmd.RequiredQuorum {
		targetCmd.Status = "queued"
	}
	if serr := d.saveStateLocked(); serr != nil {
		targetCmd.Approvers = prevApprovers
		targetCmd.Status = prevStatus
		d.mu.Unlock()
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "persist state failed"})
		return
	}
	cp := *targetCmd
	d.mu.Unlock()

	d.audit.Record(user.Username, clientIP, "command:approve", cp.Targets, cp.CommandID, req.ChallengeID, "allow", "quorum reached; status="+cp.Status)
	writeJSON(w, http.StatusOK, cp)
}

func (d *Dashboard) handleAudit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = min(n, 2000)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"chain_valid": d.audit.VerifyChain(),
		"entries":     d.audit.Entries(limit),
	})
}

func (d *Dashboard) handleListAgents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	d.mu.RLock()
	out := make([]RemoteAgent, 0, len(d.agents))
	for _, a := range d.agents {
		out = append(out, *a)
	}
	d.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{"count": len(out), "agents": out})
}

func (d *Dashboard) handleAgentRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	body := http.MaxBytesReader(w, r.Body, 128<<10)
	defer body.Close()

	var req AgentRegisterRequest
	if err := json.NewDecoder(body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json body"})
		return
	}
	if strings.TrimSpace(req.AgentID) == "" || !verifySignedTimestamp(req.Timestamp, time.Now()) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid agent_id or stale timestamp"})
		return
	}
	pubRaw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.Ed25519Pub))
	if err != nil || len(pubRaw) != ed25519.PublicKeySize {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid ed25519_pub_b64"})
		return
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.SignatureB64))
	if err != nil || len(sig) != ed25519.SignatureSize {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid signature"})
		return
	}
	msg := registerCanonicalMsg(req.AgentID, req.Timestamp, req.PQPubKeyText, req.Group, req.EnrollToken)
	if !ed25519.Verify(ed25519.PublicKey(pubRaw), []byte(msg), sig) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "agent signature verification failed"})
		return
	}
	pqPub, err := ParsePublicKey([]byte(req.PQPubKeyText))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid hybrid PQ public key"})
		return
	}

	clientIP := ResolveClientIP(r, d.cf)
	now := time.Now().UTC()
	pubHash := ed25519PubKeyHashHex(pubRaw)
	d.mu.Lock()
	if d.revokedAgents[req.AgentID] || d.revokedAgentKeys[pubHash] {
		d.mu.Unlock()
		d.audit.Record(req.AgentID, clientIP, "agent:register", []string{req.AgentID}, "", "", "deny", "agent or public key is revoked")
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "agent or signing key has been revoked"})
		return
	}
	existing, already := d.agents[req.AgentID]
	if already && !bytes.Equal(existing.Ed25519Pub, pubRaw) {
		d.mu.Unlock()
		d.audit.Record(req.AgentID, clientIP, "agent:register", []string{req.AgentID}, "", "", "deny", "agent public key mismatch (possible impersonation)")
		writeJSON(w, http.StatusConflict, map[string]string{"error": "agent key pinned to a different Ed25519 identity"})
		return
	}
	if already && existing.Status == "suspended" {
		d.mu.Unlock()
		d.audit.Record(req.AgentID, clientIP, "agent:register", []string{req.AgentID}, "", "", "deny", "agent is suspended")
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "agent is suspended"})
		return
	}
	var assignedGroup string
	if already {
		// Group is admin-controlled via handleAgentSetGroup; agents cannot
		// reassign themselves on re-registration.
		assignedGroup = existing.Group
	} else {
		assignedGroup = strings.TrimSpace(req.Group)
	}
	if !already && d.requireEnroll {
		rawTok := strings.TrimSpace(req.EnrollToken)
		if rawTok == "" {
			rawTok = strings.TrimSpace(r.Header.Get("X-CAU-Enroll-Token"))
		}
		okTok, tokGroup := d.consumeEnrollTokenLocked(rawTok, now)
		if !okTok {
			d.mu.Unlock()
			d.audit.Record(req.AgentID, clientIP, "agent:register", []string{req.AgentID}, "", "", "deny", "missing or invalid zero-trust enrollment token")
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "valid agent enrollment token required"})
			return
		}
		if assignedGroup == "" && tokGroup != "" {
			assignedGroup = tokGroup
		}
	}
	// Record replay marker only after auth + enrollment token validation so
	// unauthenticated requests cannot saturate seenAgentSigs.
	if !d.recordAgentSigLocked("reg|"+req.AgentID+"|"+strings.TrimSpace(req.SignatureB64), now.Unix()) {
		d.mu.Unlock()
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "replayed agent registration request"})
		return
	}
	if assignedGroup == "" {
		assignedGroup = "default"
	}
	if !already && len(d.agents) >= maxAgents {
		d.mu.Unlock()
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "agent registry full"})
		return
	}
	status := "active"
	if already && existing.Status != "" {
		status = existing.Status
	}
	prevAgent := existing
	d.agents[req.AgentID] = &RemoteAgent{
		AgentID:     req.AgentID,
		Hostname:    req.Hostname,
		OS:          req.OS,
		Arch:        req.Arch,
		Group:       assignedGroup,
		Transport:   req.Transport,
		Version:     req.Version,
		Status:      status,
		LastIP:      clientIP,
		LastSeen:    now,
		Ed25519Pub:  pubRaw,
		PQPublicKey: pqPub,
	}
	if serr := d.saveStateLocked(); serr != nil {
		if already {
			d.agents[req.AgentID] = prevAgent
		} else {
			delete(d.agents, req.AgentID)
		}
		d.mu.Unlock()
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "persist state failed"})
		return
	}
	d.mu.Unlock()

	d.audit.Record(req.AgentID, clientIP, "agent:register", []string{req.AgentID}, "", "", "allow", "transport="+req.Transport)
	writeJSON(w, http.StatusOK, map[string]any{"status": "registered", "agent_id": req.AgentID, "cipher_suite": CipherSuite})
}

func (d *Dashboard) handleAgentPoll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	body := http.MaxBytesReader(w, r.Body, 64<<10)
	defer body.Close()

	var req AgentPollRequest
	if err := json.NewDecoder(body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json body"})
		return
	}
	if !verifySignedTimestamp(req.Timestamp, time.Now()) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "stale poll timestamp"})
		return
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.SignatureB64))
	if err != nil || len(sig) != ed25519.SignatureSize {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid signature"})
		return
	}

	clientIP := ResolveClientIP(r, d.cf)
	d.mu.Lock()
	agent, ok := d.agents[req.AgentID]
	if !ok {
		d.mu.Unlock()
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unknown agent"})
		return
	}
	msg := fmt.Sprintf("poll|%s|%d", req.AgentID, req.Timestamp)
	if !ed25519.Verify(ed25519.PublicKey(agent.Ed25519Pub), []byte(msg), sig) {
		d.mu.Unlock()
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "agent signature invalid"})
		return
	}
	if !d.recordAgentSigLocked("poll|"+req.AgentID+"|"+strings.TrimSpace(req.SignatureB64), time.Now().UTC().Unix()) {
		d.mu.Unlock()
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "replayed agent poll request"})
		return
	}
	if agent.Status == "suspended" {
		d.mu.Unlock()
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "agent is suspended"})
		return
	}
	agent.LastSeen = time.Now().UTC()
	agent.LastIP = clientIP
	agentPQ := agent.PQPublicKey

	pending := make([]SeriousCommand, 0)
	pendingPtrs := make([]*SeriousCommand, 0)
	for _, cmd := range d.commands {
		if cmd.Status != "queued" && cmd.Status != "dispatched" {
			continue
		}
		if cmd.dispatchedAgents[agent.AgentID] {
			continue
		}
		if agentMatchesTargets(agent, cmd.Targets) {
			pending = append(pending, *cmd)
			pendingPtrs = append(pendingPtrs, cmd)
		}
	}
	matchedPolicies := make([]FleetPolicyEntry, 0)
	for _, pol := range d.policies {
		if agentMatchesTargets(agent, pol.Targets) {
			matchedPolicies = append(matchedPolicies, pol)
		}
	}
	d.mu.Unlock()

	raw, err := json.Marshal(pending)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "marshal commands"})
		return
	}
	sealed, err := Seal(agentPQ, nil, []byte(agentCommandsAAD+"|"+req.AgentID), raw)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "pq seal commands"})
		return
	}
	if len(pendingPtrs) > 0 {
		d.mu.Lock()
		type prevState struct {
			cmd    *SeriousCommand
			status string
		}
		var saved []prevState
		for _, cmd := range pendingPtrs {
			saved = append(saved, prevState{cmd: cmd, status: cmd.Status})
			cmd.dispatchedAgents[req.AgentID] = true
			if cmd.Status == "queued" {
				cmd.Status = "dispatched"
			}
		}
		if serr := d.saveStateLocked(); serr != nil {
			for _, ps := range saved {
				delete(ps.cmd.dispatchedAgents, req.AgentID)
				ps.cmd.Status = ps.status
			}
			d.mu.Unlock()
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "persist state failed"})
			return
		}
		d.mu.Unlock()
	}
	envB64 := base64.StdEncoding.EncodeToString(sealed)
	respTS := time.Now().UTC().Unix()
	pollRespMsg := pollRespCanonicalMsg(req.AgentID, respTS, envB64)
	serverSig := ed25519.Sign(d.boardSignPriv, []byte(pollRespMsg))
	writeJSON(w, http.StatusOK, map[string]any{
		"cipher_suite":      CipherSuite,
		"count":             len(pending),
		"pq_envelope_b64":   envB64,
		"policies":          matchedPolicies,
		"server_timestamp":  respTS,
		"board_ed25519_pub": base64.StdEncoding.EncodeToString(d.boardSignPub),
		"server_sig_b64":    base64.StdEncoding.EncodeToString(serverSig),
	})
}

func (d *Dashboard) handleAgentAck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	body := http.MaxBytesReader(w, r.Body, 64<<10)
	defer body.Close()

	var req AgentAckRequest
	if err := json.NewDecoder(body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json body"})
		return
	}
	if !verifySignedTimestamp(req.Timestamp, time.Now()) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "stale ack timestamp"})
		return
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.SignatureB64))
	if err != nil || len(sig) != ed25519.SignatureSize {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid signature"})
		return
	}

	clientIP := ResolveClientIP(r, d.cf)
	d.mu.Lock()
	agent, ok := d.agents[req.AgentID]
	if !ok {
		d.mu.Unlock()
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unknown agent"})
		return
	}
	msg := ackCanonicalMsg(req.AgentID, req.CommandID, req.Status, req.Detail, req.Timestamp)
	if !ed25519.Verify(ed25519.PublicKey(agent.Ed25519Pub), []byte(msg), sig) {
		d.mu.Unlock()
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "agent signature invalid"})
		return
	}
	if agent.Status == "suspended" {
		d.mu.Unlock()
		d.audit.Record(req.AgentID, clientIP, "agent:ack", []string{req.AgentID}, req.CommandID, "", "deny", "agent is suspended")
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "agent is suspended"})
		return
	}
	if !d.recordAgentSigLocked("ack|"+req.AgentID+"|"+req.CommandID+"|"+strings.TrimSpace(req.SignatureB64), time.Now().UTC().Unix()) {
		d.mu.Unlock()
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "replayed agent ack request"})
		return
	}
	var targetCmd *SeriousCommand
	for _, cmd := range d.commands {
		if cmd.CommandID == req.CommandID {
			targetCmd = cmd
			break
		}
	}
	if targetCmd == nil {
		d.mu.Unlock()
		d.audit.Record(req.AgentID, clientIP, "agent:ack", []string{req.AgentID}, req.CommandID, "", "deny", "unknown command id")
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "command not found"})
		return
	}
	if targetCmd.Status != "queued" && targetCmd.Status != "dispatched" {
		d.mu.Unlock()
		d.audit.Record(req.AgentID, clientIP, "agent:ack", []string{req.AgentID}, req.CommandID, "", "deny", "command status "+targetCmd.Status+" does not accept acks")
		writeJSON(w, http.StatusConflict, map[string]string{"error": "command is not active"})
		return
	}
	if !agentMatchesTargets(agent, targetCmd.Targets) && !targetCmd.dispatchedAgents[agent.AgentID] {
		d.mu.Unlock()
		d.audit.Record(req.AgentID, clientIP, "agent:ack", []string{req.AgentID}, req.CommandID, "", "deny", "agent not targeted by command")
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "agent is not a target of this command"})
		return
	}
	prevReceipt, hadReceipt := targetCmd.AgentReceipts[req.AgentID]
	prevCmdStatus := targetCmd.Status
	prevAgentStatus := agent.Status
	if targetCmd.AgentReceipts == nil {
		targetCmd.AgentReceipts = map[string]string{}
	}
	targetCmd.AgentReceipts[req.AgentID] = req.Status + ": " + req.Detail
	if targetCmd.Action == PermCommandIsolate && strings.EqualFold(req.Status, "executed") {
		if strings.EqualFold(strings.TrimSpace(targetCmd.Artifact), "unisolate") {
			agent.Status = "active"
		} else {
			agent.Status = "isolated"
		}
	}
	allAcked := true
	for _, a := range d.agents {
		if a.Status == "suspended" {
			continue
		}
		if agentMatchesTargets(a, targetCmd.Targets) {
			if _, done := targetCmd.AgentReceipts[a.AgentID]; !done {
				allAcked = false
				break
			}
		}
	}
	if allAcked {
		anyOK, anyFail := false, false
		for _, rcpt := range targetCmd.AgentReceipts {
			if strings.HasPrefix(strings.ToLower(rcpt), "failed:") || strings.HasPrefix(strings.ToLower(rcpt), "error:") {
				anyFail = true
			} else {
				anyOK = true
			}
		}
		switch {
		case anyFail && !anyOK:
			targetCmd.Status = "failed"
		case anyFail && anyOK:
			targetCmd.Status = "partial"
		default:
			targetCmd.Status = "completed"
		}
	}
	if serr := d.saveStateLocked(); serr != nil {
		if hadReceipt {
			targetCmd.AgentReceipts[req.AgentID] = prevReceipt
		} else {
			delete(targetCmd.AgentReceipts, req.AgentID)
		}
		targetCmd.Status = prevCmdStatus
		agent.Status = prevAgentStatus
		d.mu.Unlock()
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "persist state failed"})
		return
	}
	d.mu.Unlock()

	d.audit.Record(req.AgentID, clientIP, "agent:ack", []string{req.AgentID}, req.CommandID, "", "allow", req.Status+": "+req.Detail)
	writeJSON(w, http.StatusOK, map[string]string{"status": "recorded"})
}

const maxSeenAgentSigs = 16384

func totpErrStatus(err error) int {
	if errors.Is(err, ErrRateLimited) {
		return http.StatusTooManyRequests
	}
	return http.StatusUnauthorized
}

func (d *Dashboard) recordAgentSigLocked(key string, nowUnix int64) bool {
	if d.seenAgentSigs == nil {
		d.seenAgentSigs = map[string]int64{}
	}
	if ts, exists := d.seenAgentSigs[key]; exists && nowUnix-ts <= 600 {
		return false
	}
	if len(d.seenAgentSigs) >= maxSeenAgentSigs {
		for k, ts := range d.seenAgentSigs {
			if nowUnix-ts > 600 {
				delete(d.seenAgentSigs, k)
			}
		}
		// Never evict active replay-window entries: fail closed when saturated.
		if len(d.seenAgentSigs) >= maxSeenAgentSigs {
			return false
		}
	}
	d.seenAgentSigs[key] = nowUnix
	return true
}

func (d *Dashboard) handleIngestShard(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	body := http.MaxBytesReader(w, r.Body, 8192)
	defer body.Close()

	frame, err := io.ReadAll(io.LimitReader(body, 8192))
	if err != nil || len(frame) < icmpHeaderLen {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid ICMP/QUIC-FEC shard frame"})
		return
	}
	_, _, _, payload, perr := ParseICMPEcho(false, frame)
	if perr != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": perr.Error()})
		return
	}
	source := ResolveClientIP(r, d.cf)
	transportName := "pq-https-fec"
	if d.cf.Enabled && r.Header.Get("CF-Ray") != "" {
		transportName = "cloudflare-tunnel-fec"
	}
	delivered := d.ingestShardPayload(r.Context(), source, transportName, payload)
	writeJSON(w, http.StatusAccepted, map[string]any{
		"status":    "accepted",
		"delivered": delivered,
	})
}

func (d *Dashboard) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	_, _ = io.WriteString(w, dashboardHTML)
}

func (d *Dashboard) handleDashboardJS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = io.WriteString(w, dashboardJS) // audit:ok response headers already committed; client disconnect is unrecoverable
}

func (d *Dashboard) handlePubKey(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write(d.pubText)
}

func (d *Dashboard) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, d.Health())
}

func (d *Dashboard) handleAlerts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = min(n, d.maxAlerts)
		}
	}
	alerts := d.Alerts(limit)

	// If the caller supplies X-CAU-PQ-PubKey (base64-encoded serialized
	// PublicKey), quantum-encrypt the alert payload directly to the client!
	if pubB64 := strings.TrimSpace(r.Header.Get(headerPQPubKey)); pubB64 != "" {
		pubBytes, err := base64.StdEncoding.DecodeString(pubB64)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid X-CAU-PQ-PubKey base64"})
			return
		}
		clientPub, err := ParsePublicKey(pubBytes)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid hybrid PQ public key"})
			return
		}
		rawAlerts, err := json.Marshal(alerts)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "marshal alerts"})
			return
		}
		sealed, err := Seal(clientPub, nil, []byte(alertsExportAAD), rawAlerts)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "pq seal failed"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"cipher_suite":    CipherSuite,
			"fec_scheme":      fecSchemeName,
			"count":           len(alerts),
			"pq_envelope_b64": base64.StdEncoding.EncodeToString(sealed),
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"cipher_suite": CipherSuite,
		"fec_scheme":   fecSchemeName,
		"count":        len(alerts),
		"alerts":       alerts,
	})
}

type pqIngestRequest struct {
	PQEnvelopeB64 string `json:"pq_envelope_b64"`
	AADB64        string `json:"aad_b64,omitempty"`
}

func (d *Dashboard) handleIngestPQ(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	body := http.MaxBytesReader(w, r.Body, maxHTTPBodyBytes)
	defer body.Close()

	var req pqIngestRequest
	if err := json.NewDecoder(body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json body"})
		return
	}
	sealed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.PQEnvelopeB64))
	if err != nil || len(sealed) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid pq_envelope_b64"})
		return
	}
	var aad []byte
	if req.AADB64 != "" {
		aad, err = base64.StdEncoding.DecodeString(strings.TrimSpace(req.AADB64))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid aad_b64"})
			return
		}
	}
	rec, err := d.IngestPQEnvelope(r.Context(), ResolveClientIP(r, d.cf), aad, sealed)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"id":           rec.ID,
		"received_at":  rec.ReceivedAt,
		"cipher_suite": rec.CipherSuite,
		"relayed":      rec.Relayed,
	})
}

func (d *Dashboard) handleRelaySend(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if d.relay == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "no upstream PQ-ICMP relay configured"})
		return
	}
	if d.acl != nil {
		clientIP := ResolveClientIP(r, d.cf)
		body := http.MaxBytesReader(w, r.Body, maxHTTPBodyBytes)
		defer body.Close()
		var req struct {
			ChallengeID string          `json:"challenge_id"`
			Username    string          `json:"username"`
			TOTP1       string          `json:"totp1"`
			TOTP2       string          `json:"totp2"`
			Artifact    string          `json:"artifact"`
			Reason      string          `json:"reason"`
			Payload     json.RawMessage `json:"payload"`
		}
		if err := json.NewDecoder(body).Decode(&req); err != nil || len(bytes.TrimSpace(req.Payload)) == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid relay request"})
			return
		}
		payloadSum := sha256.Sum256(bytes.TrimSpace(req.Payload))
		boundArtifact := req.Artifact + "|sha256:" + hex.EncodeToString(payloadSum[:])
		digest := ComputeActionDigest(PermRelaySend, nil, boundArtifact, req.Reason)
		user := d.acl.Lookup(req.Username)
		if err := d.totp.Verify(req.ChallengeID, req.Username, req.TOTP1, req.TOTP2, PermRelaySend, digest, clientIP, user); err != nil {
			d.audit.Record(req.Username, clientIP, PermRelaySend, nil, "", req.ChallengeID, "deny", err.Error())
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": err.Error()})
			return
		}
		if _, err := d.acl.Authorize(req.Username, PermRelaySend, nil, clientIP, time.Now().UTC()); err != nil {
			d.audit.Record(req.Username, clientIP, PermRelaySend, nil, "", req.ChallengeID, "deny", err.Error())
			writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
			return
		}
		shards, err := d.relay.SendPayload(r.Context(), req.Payload)
		if err != nil {
			d.relayErrors.Add(1)
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		d.relayedTotal.Add(1)
		d.audit.Record(user.Username, clientIP, PermRelaySend, nil, "", req.ChallengeID, "allow", "relayed via pq-icmp")
		writeJSON(w, http.StatusAccepted, map[string]any{"status": "sent", "shards_sent": shards, "cipher_suite": CipherSuite})
		return
	}
	d.withIngestAuth(func(w http.ResponseWriter, r *http.Request) {
		body := http.MaxBytesReader(w, r.Body, maxHTTPBodyBytes)
		defer body.Close()
		raw, err := io.ReadAll(io.LimitReader(body, maxHTTPBodyBytes))
		if err != nil || len(bytes.TrimSpace(raw)) == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "empty payload"})
			return
		}
		shards, err := d.relay.SendPayload(r.Context(), raw)
		if err != nil {
			d.relayErrors.Add(1)
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		d.relayedTotal.Add(1)
		writeJSON(w, http.StatusAccepted, map[string]any{
			"status":       "sent",
			"shards_sent":  shards,
			"cipher_suite": CipherSuite,
			"fec_scheme":   fecSchemeName,
		})
	})(w, r)
}

// FetchEncryptedAlerts generates an ephemeral hybrid ML-KEM-1024 + X25519 key
// pair, requests GET <baseURL>/api/v1/alerts with X-CAU-PQ-PubKey, and
// decapsulates/decrypts the quantum-encrypted alert bundle locally.
func FetchEncryptedAlerts(ctx context.Context, baseURL, token string, limit int, client *http.Client) ([]AlertRecord, error) {
	return FetchEncryptedAlertsCF(ctx, baseURL, token, "", "", limit, client)
}

// FetchEncryptedAlertsCF adds optional Cloudflare Access Service Token headers
// for fetching quantum-encrypted alerts through a Cloudflare Tunnel.
func FetchEncryptedAlertsCF(ctx context.Context, baseURL, token, cfID, cfSec string, limit int, client *http.Client) ([]AlertRecord, error) {
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	u := strings.TrimRight(baseURL, "/") + "/api/v1/alerts"
	if limit > 0 {
		u += "?limit=" + strconv.Itoa(limit)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set(headerPQPubKey, base64.StdEncoding.EncodeToString(pub.MarshalText()))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if cfID != "" && cfSec != "" {
		req.Header.Set("CF-Access-Client-Id", cfID)
		req.Header.Set("CF-Access-Client-Secret", cfSec)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("pqicmp: dashboard returned HTTP %d", resp.StatusCode)
	}
	var env struct {
		CipherSuite   string `json:"cipher_suite"`
		PQEnvelopeB64 string `json:"pq_envelope_b64"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxEnvelopeBytes)).Decode(&env); err != nil {
		return nil, fmt.Errorf("pqicmp: decode response: %w", err)
	}
	sealed, err := base64.StdEncoding.DecodeString(env.PQEnvelopeB64)
	if err != nil {
		return nil, fmt.Errorf("pqicmp: decode pq envelope: %w", err)
	}
	plain, err := Open(priv, nil, []byte(alertsExportAAD), sealed)
	if err != nil {
		return nil, err
	}
	var alerts []AlertRecord
	if err := json.Unmarshal(plain, &alerts); err != nil {
		return nil, fmt.Errorf("pqicmp: unmarshal decrypted alerts: %w", err)
	}
	return alerts, nil
}

// SendEncryptedAlertHTTP seals alert JSON to recipient using hybrid PQ crypto
// and delivers it to POST <baseURL>/api/v1/alerts/pq.
func SendEncryptedAlertHTTP(ctx context.Context, baseURL, token string, recipient *PublicKey, signer ed25519.PrivateKey, alert any, client *http.Client) error {
	return SendEncryptedAlertHTTPCF(ctx, baseURL, token, "", "", recipient, signer, alert, client)
}

// SendEncryptedAlertHTTPCF seals alert JSON and sends over HTTPS/Cloudflare Tunnel.
func SendEncryptedAlertHTTPCF(ctx context.Context, baseURL, token, cfID, cfSec string, recipient *PublicKey, signer ed25519.PrivateKey, alert any, client *http.Client) error {
	raw, err := json.Marshal(alert)
	if err != nil {
		return err
	}
	sealed, err := Seal(recipient, signer, nil, raw)
	if err != nil {
		return err
	}
	body, err := json.Marshal(pqIngestRequest{
		PQEnvelopeB64: base64.StdEncoding.EncodeToString(sealed),
	})
	if err != nil {
		return err
	}
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	u := strings.TrimRight(baseURL, "/") + "/api/v1/alerts/pq"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if cfID != "" && cfSec != "" {
		req.Header.Set("CF-Access-Client-Id", cfID)
		req.Header.Set("CF-Access-Client-Secret", cfSec)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("pqicmp: dashboard ingest returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (d *Dashboard) handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	auth := r.Header.Get("Authorization")
	if tok, ok := strings.CutPrefix(auth, "Bearer "); ok && strings.HasPrefix(tok, sessionTokenPrefix) {
		d.mu.Lock()
		delete(d.sessions, tok)
		d.mu.Unlock()
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
}

func (d *Dashboard) handleTunnelInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	host := d.cf.Hostname
	if host == "" {
		host = d.httpAddr
	}
	target := host
	transport := "icmp"
	if d.cf.Enabled {
		target = "https://" + strings.TrimPrefix(strings.TrimPrefix(host, "https://"), "http://")
		transport = "https"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"cloudflare":          d.cf,
		"public_key_sha256":   d.pubHash,
		"http_addr":           d.httpAddr,
		"recommended_target":  target,
		"recommended_carrier": transport,
		"cloudflared_yml":     GenerateCloudflaredConfig(d.cf.Hostname, d.cf.TunnelID, "http://"+d.httpAddr, ""),
		"onboarding": map[string]string{
			"linux":   fmt.Sprintf("./packaging/deploy/deploy-agent.sh --target %s --pubkey ./dashboard.pub --pubkey-sha256 %s --transport %s --channels 4 --install-systemd", target, d.pubHash, transport),
			"windows": fmt.Sprintf(".\\packaging\\deploy\\deploy-agent.ps1 -Target \"%s\" -PubKey \".\\dashboard.pub\" -PubKeySha256 \"%s\" -Transport \"%s\" -Channels 4 -InstallTask", target, d.pubHash, transport),
			"macos":   fmt.Sprintf("cau defend --pq-icmp-target %s --pq-icmp-pubkey ./dashboard.pub --pq-icmp-transport %s --pq-icmp-channels 4", target, transport),
			"android": fmt.Sprintf("cau defend --pq-icmp-target %s --pq-icmp-pubkey ./dashboard.pub --pq-icmp-transport %s --pq-icmp-channels 4", target, transport),
		},
	})
}

func (d *Dashboard) handleAgentSetGroup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	clientIP := ResolveClientIP(r, d.cf)
	if d.acl == nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "zero-trust ACL policy required"})
		return
	}
	body := http.MaxBytesReader(w, r.Body, 64<<10)
	defer body.Close()
	var req struct {
		ChallengeID string `json:"challenge_id"`
		Username    string `json:"username"`
		TOTP1       string `json:"totp1"`
		TOTP2       string `json:"totp2"`
		AgentID     string `json:"agent_id"`
		Group       string `json:"group"`
	}
	if err := json.NewDecoder(body).Decode(&req); err != nil || strings.TrimSpace(req.AgentID) == "" || strings.TrimSpace(req.Group) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "agent_id and group are required"})
		return
	}
	digest := ComputeActionDigest(PermACLManage, []string{req.AgentID}, req.Group, "agent:set-group")
	user := d.acl.Lookup(req.Username)
	if err := d.totp.Verify(req.ChallengeID, req.Username, req.TOTP1, req.TOTP2, PermACLManage, digest, clientIP, user); err != nil {
		d.audit.Record(req.Username, clientIP, PermACLManage, []string{req.AgentID}, "", req.ChallengeID, "deny", err.Error())
		writeJSON(w, totpErrStatus(err), map[string]string{"error": err.Error()})
		return
	}
	if _, err := d.acl.Authorize(req.Username, PermACLManage, []string{req.AgentID}, clientIP, time.Now().UTC()); err != nil {
		d.audit.Record(req.Username, clientIP, PermACLManage, []string{req.AgentID}, "", req.ChallengeID, "deny", err.Error())
		writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
		return
	}
	d.mu.Lock()
	ag, ok := d.agents[req.AgentID]
	if !ok {
		d.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "agent not found"})
		return
	}
	prevGroup := ag.Group
	ag.Group = strings.TrimSpace(req.Group)
	if serr := d.saveStateLocked(); serr != nil {
		ag.Group = prevGroup
		d.mu.Unlock()
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "persist state failed"})
		return
	}
	cp := *ag
	d.mu.Unlock()
	d.audit.Record(user.Username, clientIP, PermACLManage, []string{req.AgentID}, "", req.ChallengeID, "allow", "reassigned agent group -> "+cp.Group)
	writeJSON(w, http.StatusOK, cp)
}

func (d *Dashboard) handleAgentRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	clientIP := ResolveClientIP(r, d.cf)
	if d.acl == nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "zero-trust ACL policy required"})
		return
	}
	body := http.MaxBytesReader(w, r.Body, 64<<10)
	defer body.Close()
	var req struct {
		ChallengeID string `json:"challenge_id"`
		Username    string `json:"username"`
		TOTP1       string `json:"totp1"`
		TOTP2       string `json:"totp2"`
		AgentID     string `json:"agent_id"`
		Reason      string `json:"reason"`
	}
	if err := json.NewDecoder(body).Decode(&req); err != nil || strings.TrimSpace(req.AgentID) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "agent_id is required"})
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "agent:revoke"
	}
	digest := ComputeActionDigest(PermACLManage, []string{req.AgentID}, "revoke-agent", reason)
	user := d.acl.Lookup(req.Username)
	if err := d.totp.Verify(req.ChallengeID, req.Username, req.TOTP1, req.TOTP2, PermACLManage, digest, clientIP, user); err != nil {
		d.audit.Record(req.Username, clientIP, PermACLManage, []string{req.AgentID}, "", req.ChallengeID, "deny", err.Error())
		writeJSON(w, totpErrStatus(err), map[string]string{"error": err.Error()})
		return
	}
	if _, err := d.acl.Authorize(req.Username, PermACLManage, []string{req.AgentID}, clientIP, time.Now().UTC()); err != nil {
		d.audit.Record(req.Username, clientIP, PermACLManage, []string{req.AgentID}, "", req.ChallengeID, "deny", err.Error())
		writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
		return
	}
	d.mu.Lock()
	ag, existed := d.agents[req.AgentID]
	if !existed {
		d.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "agent not found"})
		return
	}
	pubHash := ed25519PubKeyHashHex(ag.Ed25519Pub)
	prevRevAgent := d.revokedAgents[req.AgentID]
	prevRevKey := d.revokedAgentKeys[pubHash]
	d.revokedAgents[req.AgentID] = true
	d.revokedAgentKeys[pubHash] = true
	delete(d.agents, req.AgentID)
	if serr := d.saveStateLocked(); serr != nil {
		d.agents[req.AgentID] = ag
		if !prevRevAgent {
			delete(d.revokedAgents, req.AgentID)
		}
		if !prevRevKey {
			delete(d.revokedAgentKeys, pubHash)
		}
		d.mu.Unlock()
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "persist state failed"})
		return
	}
	d.mu.Unlock()
	d.audit.Record(user.Username, clientIP, PermACLManage, []string{req.AgentID}, "", req.ChallengeID, "allow", "revoked agent: "+reason)
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked", "agent_id": req.AgentID})
}

func (d *Dashboard) handleACLUsers(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		d.withReadAuth(PermACLManage, func(w http.ResponseWriter, r *http.Request) {
			if d.acl == nil {
				writeJSON(w, http.StatusOK, map[string]any{"users": []ACLUser{}})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"mass_command_quorum": d.acl.MassCommandQuorum,
				"users":               d.acl.UsersList(),
			})
		})(w, r)
	case http.MethodPost:
		clientIP := ResolveClientIP(r, d.cf)
		if d.acl == nil {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "zero-trust ACL policy required"})
			return
		}
		body := http.MaxBytesReader(w, r.Body, 64<<10)
		defer body.Close()
		var req struct {
			ChallengeID   string   `json:"challenge_id"`
			Username      string   `json:"username"`
			TOTP1         string   `json:"totp1"`
			TOTP2         string   `json:"totp2"`
			NewUser       string   `json:"new_user"`
			Role          string   `json:"role"`
			AllowedAgents []string `json:"allowed_agents"`
			AllowedCIDRs  []string `json:"allowed_cidrs"`
		}
		if err := json.NewDecoder(body).Decode(&req); err != nil || strings.TrimSpace(req.NewUser) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "new_user and role are required"})
			return
		}
		sortedCIDRs := append([]string(nil), req.AllowedCIDRs...)
		slices.Sort(sortedCIDRs)
		digest := ComputeActionDigest(PermACLManage, req.AllowedAgents, req.NewUser+":"+req.Role, "acl:add-user|cidrs="+strings.Join(sortedCIDRs, ","))
		admin := d.acl.Lookup(req.Username)
		if err := d.totp.Verify(req.ChallengeID, req.Username, req.TOTP1, req.TOTP2, PermACLManage, digest, clientIP, admin); err != nil {
			d.audit.Record(req.Username, clientIP, PermACLManage, []string{req.NewUser}, "", req.ChallengeID, "deny", err.Error())
			writeJSON(w, totpErrStatus(err), map[string]string{"error": err.Error()})
			return
		}
		if _, err := d.acl.Authorize(req.Username, PermACLManage, nil, clientIP, time.Now().UTC()); err != nil {
			d.audit.Record(req.Username, clientIP, PermACLManage, []string{req.NewUser}, "", req.ChallengeID, "deny", err.Error())
			writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
			return
		}
		created, err := d.acl.AddUser(req.NewUser, Role(strings.TrimSpace(req.Role)), req.AllowedAgents, req.AllowedCIDRs, nil)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if d.aclPath != "" {
			if serr := d.acl.SaveACLFile(d.aclPath); serr != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "persist ACL failed: " + serr.Error()})
				return
			}
		}
		d.audit.Record(admin.Username, clientIP, PermACLManage, []string{created.Username}, "", req.ChallengeID, "allow", "enrolled user role="+string(created.Role))
		writeJSON(w, http.StatusCreated, map[string]any{
			"username":       created.Username,
			"role":           created.Role,
			"allowed_agents": created.AllowedAgents,
			"layer1_uri":     OTPAuthURI("CAU-ZeroTrust", created.Username, "L1", created.SeedA, created.TOTPAlgo),
			"layer2_uri":     OTPAuthURI("CAU-ZeroTrust", created.Username, "L2", created.SeedB, created.TOTPAlgo),
		})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (d *Dashboard) handleACLRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	clientIP := ResolveClientIP(r, d.cf)
	if d.acl == nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "zero-trust ACL policy required"})
		return
	}
	body := http.MaxBytesReader(w, r.Body, 64<<10)
	defer body.Close()
	var req struct {
		ChallengeID string `json:"challenge_id"`
		Username    string `json:"username"`
		TOTP1       string `json:"totp1"`
		TOTP2       string `json:"totp2"`
		TargetUser  string `json:"target_user"`
	}
	if err := json.NewDecoder(body).Decode(&req); err != nil || strings.TrimSpace(req.TargetUser) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "target_user is required"})
		return
	}
	digest := ComputeActionDigest(PermACLManage, []string{req.TargetUser}, "revoke-user", "acl:revoke")
	admin := d.acl.Lookup(req.Username)
	if err := d.totp.Verify(req.ChallengeID, req.Username, req.TOTP1, req.TOTP2, PermACLManage, digest, clientIP, admin); err != nil {
		d.audit.Record(req.Username, clientIP, PermACLManage, []string{req.TargetUser}, "", req.ChallengeID, "deny", err.Error())
		writeJSON(w, totpErrStatus(err), map[string]string{"error": err.Error()})
		return
	}
	if _, err := d.acl.Authorize(req.Username, PermACLManage, nil, clientIP, time.Now().UTC()); err != nil {
		d.audit.Record(req.Username, clientIP, PermACLManage, []string{req.TargetUser}, "", req.ChallengeID, "deny", err.Error())
		writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
		return
	}
	if err := d.acl.Revoke(req.TargetUser); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	// Immediately terminate all active read sessions of the revoked user.
	d.mu.Lock()
	for tok, s := range d.sessions {
		if s.Username == strings.TrimSpace(req.TargetUser) {
			delete(d.sessions, tok)
		}
	}
	d.mu.Unlock()
	if d.aclPath != "" {
		if serr := d.acl.SaveACLFile(d.aclPath); serr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "persist ACL failed: " + serr.Error()})
			return
		}
	}
	d.audit.Record(admin.Username, clientIP, PermACLManage, []string{req.TargetUser}, "", req.ChallengeID, "allow", "revoked operator and terminated sessions")
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked", "target_user": req.TargetUser})
}
