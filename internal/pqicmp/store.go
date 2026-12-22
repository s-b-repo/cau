package pqicmp

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/s-b-repo/cau/internal/safefs"
)

// FleetPolicyEntry represents a centrally managed allowlist or blocklist/quarantine
// rule enforced across matching agent groups.
type FleetPolicyEntry struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"` // "allow" or "quarantine"
	Targets   []string  `json:"targets"`
	Artifact  string    `json:"artifact"` // SHA-256, file path, or rule name
	Reason    string    `json:"reason"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

// EnrollToken is a time-limited, usage-bounded Zero-Trust onboarding token
// required for new remote agents to register with the Management Board.
type EnrollToken struct {
	ID        string    `json:"id"`
	TokenHash string    `json:"token_hash"` // SHA-256 hex of raw token (raw secret never persisted in plaintext!)
	Group     string    `json:"group"`      // default group bound to agents onboarded with this token
	MaxUses   int       `json:"max_uses"`   // 0 = unlimited until expiry
	Uses      int       `json:"uses"`
	ExpiresAt time.Time `json:"expires_at"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	Revoked   bool      `json:"revoked,omitempty"`
}

// persistedAgent is the JSON-serializable form of RemoteAgent (including
// pinned Ed25519 and hybrid ML-KEM-1024+X25519 public keys).
type persistedAgent struct {
	AgentID      string    `json:"agent_id"`
	Hostname     string    `json:"hostname"`
	OS           string    `json:"os"`
	Arch         string    `json:"arch"`
	Group        string    `json:"group"`
	Transport    string    `json:"transport"`
	Version      string    `json:"version,omitempty"`
	Status       string    `json:"status,omitempty"` // active, isolated, suspended
	LastIP       string    `json:"last_ip"`
	LastSeen     time.Time `json:"last_seen"`
	Ed25519Pub   []byte    `json:"ed25519_pub"`
	PQPubKeyText string    `json:"pq_pubkey_text"`
}

type persistedCommand struct {
	SeriousCommand
	DispatchedAgents map[string]bool `json:"dispatched_agents,omitempty"`
}

type boardStateSnapshot struct {
	Version          int                `json:"version"`
	SavedAt          time.Time          `json:"saved_at"`
	Agents           []persistedAgent   `json:"agents"`
	RevokedAgents    map[string]bool    `json:"revoked_agents,omitempty"`
	RevokedAgentKeys map[string]bool    `json:"revoked_agent_keys,omitempty"`
	Commands         []persistedCommand `json:"commands"`
	Policies         []FleetPolicyEntry `json:"policies"`
	EnrollTokens     []EnrollToken      `json:"enroll_tokens"`
}

func ed25519PubKeyHashHex(pub []byte) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

// saveStateLocked atomically writes agents, revocation tombstones, commands,
// policies, and enrollment tokens to d.statePath (mode 0600, temp-file + rename).
// Caller must hold d.mu.
func (d *Dashboard) saveStateLocked() error {
	if d.statePath == "" {
		return nil
	}
	revAgents := make(map[string]bool, len(d.revokedAgents))
	for k, v := range d.revokedAgents {
		if v {
			revAgents[k] = true
		}
	}
	revKeys := make(map[string]bool, len(d.revokedAgentKeys))
	for k, v := range d.revokedAgentKeys {
		if v {
			revKeys[k] = true
		}
	}
	snap := boardStateSnapshot{
		Version:          1,
		SavedAt:          time.Now().UTC(),
		Agents:           make([]persistedAgent, 0, len(d.agents)),
		RevokedAgents:    revAgents,
		RevokedAgentKeys: revKeys,
		Commands:         make([]persistedCommand, 0, len(d.commands)),
		Policies:         append([]FleetPolicyEntry(nil), d.policies...),
		EnrollTokens:     append([]EnrollToken(nil), d.enrollTokens...),
	}
	for _, a := range d.agents {
		pqText := ""
		if a.PQPublicKey != nil {
			pqText = string(a.PQPublicKey.MarshalText())
		}
		snap.Agents = append(snap.Agents, persistedAgent{
			AgentID:      a.AgentID,
			Hostname:     a.Hostname,
			OS:           a.OS,
			Arch:         a.Arch,
			Group:        a.Group,
			Transport:    a.Transport,
			Version:      a.Version,
			Status:       a.Status,
			LastIP:       a.LastIP,
			LastSeen:     a.LastSeen,
			Ed25519Pub:   append([]byte(nil), a.Ed25519Pub...),
			PQPubKeyText: pqText,
		})
	}
	for _, c := range d.commands {
		disp := make(map[string]bool, len(c.dispatchedAgents))
		for k, v := range c.dispatchedAgents {
			disp[k] = v
		}
		snap.Commands = append(snap.Commands, persistedCommand{
			SeriousCommand:   *c,
			DispatchedAgents: disp,
		})
	}
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return safefs.WriteFileAtomic(d.statePath, data, 0o600)
}

func (d *Dashboard) loadExistingState() {
	if d.statePath == "" {
		return
	}
	data, _, err := safefs.ReadFileNoFollow(d.statePath, 16<<20)
	if err != nil {
		return
	}
	var snap boardStateSnapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return
	}
	for _, pa := range snap.Agents {
		pqPub, err := ParsePublicKey([]byte(pa.PQPubKeyText))
		if err != nil || len(pa.Ed25519Pub) != ed25519.PublicKeySize {
			continue
		}
		if snap.RevokedAgents[pa.AgentID] || snap.RevokedAgentKeys[ed25519PubKeyHashHex(pa.Ed25519Pub)] {
			continue
		}
		status := pa.Status
		if status == "" {
			status = "active"
		}
		d.agents[pa.AgentID] = &RemoteAgent{
			AgentID:     pa.AgentID,
			Hostname:    pa.Hostname,
			OS:          pa.OS,
			Arch:        pa.Arch,
			Group:       pa.Group,
			Transport:   pa.Transport,
			Version:     pa.Version,
			Status:      status,
			LastIP:      pa.LastIP,
			LastSeen:    pa.LastSeen,
			Ed25519Pub:  pa.Ed25519Pub,
			PQPublicKey: pqPub,
		}
	}
	for _, pc := range snap.Commands {
		cmd := pc.SeriousCommand
		if cmd.AgentReceipts == nil {
			cmd.AgentReceipts = map[string]string{}
		}
		cmd.dispatchedAgents = pc.DispatchedAgents
		if cmd.dispatchedAgents == nil {
			cmd.dispatchedAgents = map[string]bool{}
		}
		d.commands = append(d.commands, &cmd)
	}
	d.policies = append(d.policies, snap.Policies...)
	d.enrollTokens = append(d.enrollTokens, snap.EnrollTokens...)
	for k, v := range snap.RevokedAgents {
		if v {
			d.revokedAgents[k] = true
		}
	}
	for k, v := range snap.RevokedAgentKeys {
		if v {
			d.revokedAgentKeys[k] = true
		}
	}
}

// ── Security Hardening: TLS 1.3, Origin CSRF Guard, Per-IP Rate Limiter ─────

// GenerateSelfSignedTLS creates an ECDSA P-384 self-signed TLS certificate and
// private key (mode 0600) with SANs for localhost and hostOrIP so LAN/Internet
// deployments can run native TLS 1.3 immediately on first boot.
func GenerateSelfSignedTLS(certPath, keyPath, hostOrIP string) error {
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return fmt.Errorf("pqicmp: generate ECDSA P-384 key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return fmt.Errorf("pqicmp: generate cert serial: %w", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "CAU Zero-Trust Management Board",
			Organization: []string{"CAU EDR"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(825 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	h := strings.TrimSpace(hostOrIP)
	if h != "" {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return fmt.Errorf("pqicmp: create TLS certificate: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return fmt.Errorf("pqicmp: marshal EC private key: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := safefs.WriteFileAtomic(certPath, certPEM, 0o644); err != nil {
		return err
	}
	if err := safefs.WriteFileAtomic(keyPath, keyPEM, 0o600); err != nil {
		return err
	}
	return nil
}

// HardenedTLSConfig returns a TLS 1.3 minimum server tls.Config.
func HardenedTLSConfig(certPath, keyPath string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("pqicmp: load TLS keypair: %w", err)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}, nil
}

// checkSameOrigin blocks cross-site browser POST/PUT/DELETE requests (CSRF).
// Non-browser CLI/agent clients that omit the Origin header are unaffected.
func checkSameOrigin(r *http.Request, cf CloudflareConfig) error {
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return nil
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return nil
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return errors.New("pqicmp: invalid Origin header")
	}
	reqScheme := "http"
	if r.TLS != nil || (cf.Enabled && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")) {
		reqScheme = "https"
	}
	if strings.EqualFold(u.Host, r.Host) && strings.EqualFold(u.Scheme, reqScheme) {
		return nil
	}
	if cf.Enabled && cf.Hostname != "" && strings.EqualFold(u.Hostname(), cf.Hostname) && strings.EqualFold(u.Scheme, "https") {
		return nil
	}
	return fmt.Errorf("pqicmp: cross-origin request rejected (origin=%q host=%q)", origin, r.Host)
}

// ipRateLimiter bounds per-IP request volume on the HTTP control plane.
type ipRateLimiter struct {
	mu      sync.Mutex
	maxReq  int
	window  time.Duration
	buckets map[string]*ipWindow
}

func newIPRateLimiter(maxReq int, window time.Duration) *ipRateLimiter {
	if maxReq <= 0 {
		maxReq = 240
	}
	if window <= 0 {
		window = time.Minute
	}
	return &ipRateLimiter{
		maxReq:  maxReq,
		window:  window,
		buckets: map[string]*ipWindow{},
	}
}

func (l *ipRateLimiter) Allow(ip string, now time.Time) bool {
	if ip == "" {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.buckets) > 8192 {
		for k, b := range l.buckets {
			if now.After(b.reset) {
				delete(l.buckets, k)
			}
		}
	}
	b := l.buckets[ip]
	if b == nil || now.After(b.reset) {
		l.buckets[ip] = &ipWindow{count: 1, reset: now.Add(l.window)}
		return true
	}
	b.count++
	return b.count <= l.maxReq
}

func hashSecretHex(secret string) string {
	return ComputeActionDigest("enroll-token", nil, strings.TrimSpace(secret), "")
}

func secureSecretMatch(gotHash, wantHash string) bool {
	if len(gotHash) == 0 || len(gotHash) != len(wantHash) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(gotHash), []byte(wantHash)) == 1
}
