package pqicmp

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/s-b-repo/cau/internal/safefs"
)

// True Zero-Trust ACL & Tamper-Evident Audit Log.
//
// Core Zero-Trust invariants:
//   1. Default Deny: no user, IP, host, or session is trusted unless an
//      explicit, active, non-expired ACL rule matches BOTH the action AND
//      every targeted agent/group AND the client's source CIDR.
//   2. Serious commands (mass_quarantine, mass_allow, quarantine, allow,
//      isolate, kill, relay_send, acl_manage) ALWAYS require fresh per-action
//      Double 8-Digit TOTP verification bound to the exact SHA-256 digest of
//      the command — even for admins, and never satisfied by a session token.
//   3. Optional Dual-Control Quorum: mass_quarantine / mass_allow can require
//      two distinct authorized admins, each passing independent Double-TOTP.
//   4. Every allow/deny decision and command execution is recorded in a
//      hash-chained append-only audit trail.

// Role names built-in least-privilege roles.
type Role string

const (
	RoleViewer    Role = "viewer"
	RoleAuditor   Role = "auditor"
	RoleResponder Role = "responder"
	RoleAdmin     Role = "admin"
)

// Granular permissions enforced by the Zero-Trust ACL engine.
const (
	PermHealthRead            = "health:read"
	PermAlertsRead            = "alerts:read"
	PermAgentsRead            = "agents:read"
	PermAuditRead             = "audit:read"
	PermCommandQuarantine     = "command:quarantine"
	PermCommandAllow          = "command:allow"
	PermCommandIsolate        = "command:isolate"
	PermCommandKill           = "command:kill"
	PermCommandMassQuarantine = "command:mass_quarantine"
	PermCommandMassAllow      = "command:mass_allow"
	PermRelaySend             = "relay:send"
	PermACLManage             = "acl:manage"
)

// SeriousActions are actions that NEVER trust a session cookie/token and ALWAYS
// require a fresh, action-bound Double 8-Digit TOTP verification.
var SeriousActions = map[string]bool{
	PermCommandQuarantine:     true,
	PermCommandAllow:          true,
	PermCommandIsolate:        true,
	PermCommandKill:           true,
	PermCommandMassQuarantine: true,
	PermCommandMassAllow:      true,
	PermRelaySend:             true,
	PermACLManage:             true,
}

// MassActions are fleet-wide serious commands that can require Dual-Control
// Quorum (2 distinct admins passing Double 8-Digit TOTP).
var MassActions = map[string]bool{
	PermCommandMassQuarantine: true,
	PermCommandMassAllow:      true,
}

var (
	ErrACLDenied = errors.New("pqicmp: access denied by zero-trust ACL policy")
	ErrBadRole   = errors.New("pqicmp: unknown ACL role (use viewer, auditor, responder, or admin)")
)

// RolePermissions returns the default least-privilege permission set for role.
func RolePermissions(r Role) ([]string, error) {
	switch r {
	case RoleViewer:
		return []string{PermHealthRead, PermAlertsRead, PermAgentsRead}, nil
	case RoleAuditor:
		return []string{PermHealthRead, PermAlertsRead, PermAgentsRead, PermAuditRead}, nil
	case RoleResponder:
		return []string{
			PermHealthRead, PermAlertsRead, PermAgentsRead,
			PermCommandQuarantine, PermCommandAllow, PermCommandIsolate, PermCommandKill,
		}, nil
	case RoleAdmin:
		return []string{
			PermHealthRead, PermAlertsRead, PermAgentsRead, PermAuditRead,
			PermCommandQuarantine, PermCommandAllow, PermCommandIsolate, PermCommandKill,
			PermCommandMassQuarantine, PermCommandMassAllow,
			PermRelaySend, PermACLManage,
		}, nil
	default:
		return nil, fmt.Errorf("%w: %q", ErrBadRole, r)
	}
}

// ACLUser represents one operator enrolled for passwordless Double 8-Digit TOTP.
// There is NO password field by design.
type ACLUser struct {
	Username      string     `json:"username"`
	Role          Role       `json:"role"`
	Permissions   []string   `json:"permissions"`
	AllowedAgents []string   `json:"allowed_agents"` // glob patterns e.g. "workstations/*", "srv-01", "*"
	AllowedCIDRs  []string   `json:"allowed_cidrs,omitempty"`
	SeedA         string     `json:"seed_a"` // Layer 1 8-digit TOTP Base32 seed
	SeedB         string     `json:"seed_b"` // Layer 2 8-digit TOTP Base32 seed (separate device)
	TOTPAlgo      string     `json:"totp_algo,omitempty"`
	Disabled      bool       `json:"disabled,omitempty"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
}

// ACLPolicy is the zero-trust access control configuration loaded by the dashboard.
type ACLPolicy struct {
	Version           int        `json:"version"`
	DefaultDeny       bool       `json:"default_deny"`
	MassCommandQuorum int        `json:"mass_command_quorum"` // 1 or 2 distinct admins for mass_quarantine/mass_allow
	ReadSessionTTLSec int        `json:"read_session_ttl_sec"`
	Users             []*ACLUser `json:"users"`

	mu sync.RWMutex
}

// NewACLPolicy creates an empty default-deny Zero-Trust ACL policy.
func NewACLPolicy(massQuorum int) *ACLPolicy {
	if massQuorum < 1 {
		massQuorum = 1
	}
	if massQuorum > 2 {
		massQuorum = 2
	}
	return &ACLPolicy{
		Version:           1,
		DefaultDeny:       true,
		MassCommandQuorum: massQuorum,
		ReadSessionTTLSec: 300, // 5-minute IP-bound read-only session (never valid for serious commands)
		Users:             []*ACLUser{},
	}
}

// LoadACLFile reads a mode-0600 Zero-Trust ACL JSON file from disk.
func LoadACLFile(path string) (*ACLPolicy, error) {
	data, err := safefs.ReadFile(path, 16<<20)
	if err != nil {
		return nil, err
	}
	var p ACLPolicy
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("pqicmp: parse ACL %s: %w", path, err)
	}
	p.DefaultDeny = true // always enforce default-deny
	if p.MassCommandQuorum < 1 {
		p.MassCommandQuorum = 1
	}
	if p.ReadSessionTTLSec <= 0 {
		p.ReadSessionTTLSec = 300
	}
	return &p, nil
}

// SaveACLFile writes the ACL policy to disk atomically with strict mode 0600
// permissions because it stores the users' TOTP seeds.
func (p *ACLPolicy) SaveACLFile(filePath string) error {
	p.mu.RLock()
	data, err := json.MarshalIndent(p, "", "  ")
	p.mu.RUnlock()
	if err != nil {
		return err
	}
	return safefs.WriteFileAtomic(filePath, append(data, '\n'), 0o600)
}

// AddUser creates and enrolls a new passwordless operator with two fresh
// independent 8-digit TOTP seeds.
func (p *ACLPolicy) AddUser(username string, role Role, allowedAgents, allowedCIDRs []string, extraPerms []string) (*ACLUser, error) {
	uname := strings.TrimSpace(username)
	if uname == "" {
		return nil, errors.New("pqicmp: username is required")
	}
	perms, err := RolePermissions(role)
	if err != nil {
		return nil, err
	}
	for _, ep := range extraPerms {
		ep = strings.TrimSpace(ep)
		if ep != "" && !slices.Contains(perms, ep) {
			perms = append(perms, ep)
		}
	}
	for _, c := range allowedCIDRs {
		if _, err := netip.ParsePrefix(strings.TrimSpace(c)); err != nil {
			return nil, fmt.Errorf("pqicmp: invalid CIDR %q: %w", c, err)
		}
	}
	if len(allowedAgents) == 0 {
		if role == RoleAdmin || role == RoleViewer || role == RoleAuditor {
			allowedAgents = []string{"*"}
		} else {
			return nil, errors.New("pqicmp: responder role requires explicit --agents scope (e.g. 'workstations/*' or '*')")
		}
	}
	seedA, seedB, err := GenerateDoubleTOTPSeeds()
	if err != nil {
		return nil, err
	}

	u := &ACLUser{
		Username:      uname,
		Role:          role,
		Permissions:   perms,
		AllowedAgents: append([]string(nil), allowedAgents...),
		AllowedCIDRs:  append([]string(nil), allowedCIDRs...),
		SeedA:         seedA,
		SeedB:         seedB,
		TOTPAlgo:      TOTPDefaultAlgo,
		CreatedAt:     time.Now().UTC(),
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	for _, existing := range p.Users {
		if existing.Username == uname {
			return nil, fmt.Errorf("pqicmp: user %q already exists in ACL", uname)
		}
	}
	p.Users = append(p.Users, u)
	cp := *u
	return &cp, nil
}

// Lookup returns a copy of the ACLUser by username, or nil if absent.
func (p *ACLPolicy) Lookup(username string) *ACLUser {
	if p == nil {
		return nil
	}
	uname := strings.TrimSpace(username)
	p.mu.RLock()
	defer p.mu.RUnlock()
	for _, u := range p.Users {
		if u.Username == uname {
			cp := *u
			cp.Permissions = append([]string(nil), u.Permissions...)
			cp.AllowedAgents = append([]string(nil), u.AllowedAgents...)
			cp.AllowedCIDRs = append([]string(nil), u.AllowedCIDRs...)
			return &cp
		}
	}
	return nil
}

// Revoke disables an operator immediately so no future auth or command succeeds.
func (p *ACLPolicy) Revoke(username string) error {
	uname := strings.TrimSpace(username)
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, u := range p.Users {
		if u.Username == uname {
			u.Disabled = true
			return nil
		}
	}
	return fmt.Errorf("pqicmp: user %q not found in ACL", uname)
}

// UsersList returns sanitized summaries (with TOTP seeds scrubbed).
func (p *ACLPolicy) UsersList() []ACLUser {
	if p == nil {
		return nil
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]ACLUser, 0, len(p.Users))
	for _, u := range p.Users {
		cp := *u
		cp.SeedA = "[REDACTED]"
		cp.SeedB = "[REDACTED]"
		out = append(out, cp)
	}
	return out
}

// Authorize evaluates zero-trust access for (username, action, targets, clientIP).
// Default-deny: returns (user, nil) ONLY when every check passes.
func (p *ACLPolicy) Authorize(username, action string, targets []string, clientIP string, now time.Time) (*ACLUser, error) {
	if p == nil {
		return nil, fmt.Errorf("%w: no ACL policy configured", ErrACLDenied)
	}
	u := p.Lookup(username)
	if u == nil {
		return nil, fmt.Errorf("%w: unknown principal", ErrACLDenied)
	}
	if u.Disabled {
		return nil, fmt.Errorf("%w: principal disabled", ErrACLDenied)
	}
	if u.ExpiresAt != nil && now.After(*u.ExpiresAt) {
		return nil, fmt.Errorf("%w: principal expired", ErrACLDenied)
	}
	if !ipAllowed(clientIP, u.AllowedCIDRs) {
		return nil, fmt.Errorf("%w: source IP %q outside allowed CIDRs", ErrACLDenied, clientIP)
	}
	if !slices.Contains(u.Permissions, action) {
		return nil, fmt.Errorf("%w: role %q lacks permission %q", ErrACLDenied, u.Role, action)
	}
	// For agent-scoped commands, verify EVERY target matches at least one
	// AllowedAgents pattern. Wildcard "*" target requires "*" in AllowedAgents.
	if len(targets) > 0 {
		for _, tgt := range targets {
			if !targetMatchesPatterns(tgt, u.AllowedAgents) {
				return nil, fmt.Errorf("%w: target %q outside allowed agent scope", ErrACLDenied, tgt)
			}
		}
	}
	return u, nil
}

func ipAllowed(clientIP string, cidrs []string) bool {
	if len(cidrs) == 0 {
		return true
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(clientIP))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, raw := range cidrs {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func targetMatchesPatterns(target string, patterns []string) bool {
	tgt := strings.TrimSpace(target)
	if tgt == "" {
		return false
	}
	for _, pat := range patterns {
		pat = strings.TrimSpace(pat)
		if pat == "*" {
			return true
		}
		// Never let a narrow pattern authorize a fleet-wide wildcard target.
		if tgt == "*" {
			continue
		}
		if ok, err := path.Match(pat, tgt); err == nil && ok {
			return true
		}
		if strings.HasSuffix(pat, "/*") && strings.HasPrefix(tgt, strings.TrimSuffix(pat, "*")) {
			return true
		}
	}
	return false
}

// ComputeActionDigest produces the canonical SHA-256 hex digest binding a
// Double 8-Digit TOTP challenge to one exact serious command and target set.
func ComputeActionDigest(action string, targets []string, artifact, reason string) string {
	normTargets := make([]string, len(targets))
	for i, t := range targets {
		normTargets[i] = strings.TrimSpace(t)
	}
	slices.Sort(normTargets)
	canonical := strings.Join([]string{
		strings.TrimSpace(action),
		strings.Join(normTargets, ","),
		strings.TrimSpace(artifact),
		strings.TrimSpace(reason),
	}, "\x00")
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

// AuditEntry is one immutable, hash-chained zero-trust audit record.
type AuditEntry struct {
	Seq         uint64    `json:"seq"`
	Timestamp   time.Time `json:"timestamp"`
	Actor       string    `json:"actor"`
	ClientIP    string    `json:"client_ip"`
	Action      string    `json:"action"`
	Targets     []string  `json:"targets,omitempty"`
	CommandID   string    `json:"command_id,omitempty"`
	ChallengeID string    `json:"challenge_id,omitempty"`
	Decision    string    `json:"decision"` // "allow" or "deny"
	Reason      string    `json:"reason,omitempty"`
	PrevHash    string    `json:"prev_hash"`
	EntryHash   string    `json:"entry_hash"`
}

// AuditLog maintains an in-memory ring + optional mode-0600 append-only JSONL
// hash-chained zero-trust audit log.
type AuditLog struct {
	mu       sync.Mutex
	path     string
	maxItems int
	seq      uint64
	lastHash string
	entries  []AuditEntry
}

// NewAuditLog initializes a hash-chained AuditLog and reloads existing entries
// from logPath if the file already exists on disk (preserving chain continuity).
func NewAuditLog(logPath string, maxItems int) *AuditLog {
	if maxItems <= 0 {
		maxItems = 2000
	}
	a := &AuditLog{
		path:     logPath,
		maxItems: maxItems,
		lastHash: strings.Repeat("0", 64),
		entries:  make([]AuditEntry, 0, min(maxItems, 64)),
	}
	if logPath != "" {
		a.loadExisting()
	}
	return a
}

func (a *AuditLog) loadExisting() {
	f, _, err := safefs.OpenNoFollow(a.path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e AuditEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			continue
		}
		if e.Seq > a.seq {
			a.seq = e.Seq
		}
		if e.EntryHash != "" {
			a.lastHash = e.EntryHash
		}
		if len(a.entries) >= a.maxItems {
			a.entries = append(a.entries[1:], e)
		} else {
			a.entries = append(a.entries, e)
		}
	}
	_ = sc.Err() // audit:ok best-effort reload of existing audit log; keep parsed prefix on truncated tail
}

// appendFileNoFollow appends line to path (mode 0600) without following a
// symlink at path.
func appendFileNoFollow(filePath string, line []byte) error {
	dir := filepath.Dir(filePath)
	if dir == "" {
		dir = "."
	}
	base := filepath.Base(filePath)
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	f, err := root.OpenFile(base, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) // audit:ok os.Root.OpenFile confines path to dir and refuses symlinks
	if err != nil {
		return err
	}
	_, werr := f.Write(line)
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	return cerr
}

// Record appends a hash-chained audit entry.
func (a *AuditLog) Record(actor, clientIP, action string, targets []string, commandID, challengeID, decision, reason string) AuditEntry {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.seq++
	e := AuditEntry{
		Seq:         a.seq,
		Timestamp:   time.Now().UTC(),
		Actor:       actor,
		ClientIP:    clientIP,
		Action:      action,
		Targets:     append([]string(nil), targets...),
		CommandID:   commandID,
		ChallengeID: challengeID,
		Decision:    decision,
		Reason:      reason,
		PrevHash:    a.lastHash,
	}
	e.EntryHash = hashAuditEntry(e)
	a.lastHash = e.EntryHash

	if a.maxItems > 0 && len(a.entries) >= a.maxItems {
		copy(a.entries, a.entries[1:])
		a.entries[len(a.entries)-1] = e // audit:ok guarded by a.maxItems > 0 && len(a.entries) >= a.maxItems
	} else {
		a.entries = append(a.entries, e)
	}

	if a.path != "" {
		if line, err := json.Marshal(e); err == nil {
			line = append(line, '\n')
			_ = appendFileNoFollow(a.path, line)
		}
	}
	return e
}

// Entries returns the latest limit entries (newest first).
func (a *AuditLog) Entries(limit int) []AuditEntry {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := len(a.entries)
	if limit <= 0 || limit > n {
		limit = n
	}
	out := make([]AuditEntry, 0, limit)
	for i := n - 1; i >= n-limit; i-- {
		out = append(out, a.entries[i])
	}
	return out
}

// VerifyChain validates the hash chain across all retained audit entries.
func (a *AuditLog) VerifyChain() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	genesis := strings.Repeat("0", 64)
	for i, e := range a.entries {
		if hashAuditEntry(e) != e.EntryHash {
			return false
		}
		if i == 0 {
			if len(a.entries) < a.maxItems && e.Seq != 1 {
				return false
			}
			if e.Seq == 1 && e.PrevHash != genesis {
				return false
			}
			continue
		}
		if e.Seq != a.entries[i-1].Seq+1 || e.PrevHash != a.entries[i-1].EntryHash {
			return false
		}
	}
	return true
}

func hashAuditEntry(e AuditEntry) string {
	e.EntryHash = ""
	raw, err := json.Marshal(e)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
