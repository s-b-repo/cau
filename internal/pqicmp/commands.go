package pqicmp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	sessionTokenPrefix = "zt_"
	agentSigWindow     = 120 * time.Second
	agentCommandsAAD   = "cau-agent-commands-v1"
)

// CommandAction maps short CLI/UI action verbs to canonical ACL permissions.
func CommandPermission(action string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "quarantine", PermCommandQuarantine:
		return PermCommandQuarantine, nil
	case "allow", PermCommandAllow:
		return PermCommandAllow, nil
	case "mass_quarantine", "mass-quarantine", PermCommandMassQuarantine:
		return PermCommandMassQuarantine, nil
	case "mass_allow", "mass-allow", PermCommandMassAllow:
		return PermCommandMassAllow, nil
	case "isolate", PermCommandIsolate:
		return PermCommandIsolate, nil
	case "kill", PermCommandKill:
		return PermCommandKill, nil
	default:
		return "", fmt.Errorf("pqicmp: unknown command action %q", action)
	}
}

// RemoteAgent tracks an endpoint running CAU on a separate device or server
// (over LAN, public Internet, or Cloudflare Tunnel).
type RemoteAgent struct {
	AgentID     string     `json:"agent_id"`
	Hostname    string     `json:"hostname"`
	OS          string     `json:"os"`
	Arch        string     `json:"arch"`
	Group       string     `json:"group"`
	Transport   string     `json:"transport"`
	Version     string     `json:"version,omitempty"`
	Status      string     `json:"status"` // active, isolated, suspended
	LastIP      string     `json:"last_ip"`
	LastSeen    time.Time  `json:"last_seen"`
	Ed25519Pub  []byte     `json:"-"`
	PQPublicKey *PublicKey `json:"-"`
}

// SeriousCommand is an ACL-authorized, Double 8-Digit TOTP verified command
// dispatched from the Management Dashboard to one or more remote agents.
type SeriousCommand struct {
	CommandID        string            `json:"command_id"`
	Action           string            `json:"action"` // canonical PermCommand*
	Targets          []string          `json:"targets"`
	Artifact         string            `json:"artifact"`
	Reason           string            `json:"reason"`
	ActionDigest     string            `json:"action_digest"`
	RequestedBy      string            `json:"requested_by"`
	Approvers        []string          `json:"approvers"`
	RequiredQuorum   int               `json:"required_quorum"`
	Status           string            `json:"status"` // pending_quorum, queued, dispatched, completed
	CreatedAt        time.Time         `json:"created_at"`
	AgentReceipts    map[string]string `json:"agent_receipts,omitempty"`
	dispatchedAgents map[string]bool
}

type readSession struct {
	Token     string
	Username  string
	ClientIP  string
	ExpiresAt time.Time
}

// ChallengeRequest asks the dashboard for a single-use Double-TOTP challenge.
type ChallengeRequest struct {
	Username string   `json:"username"`
	Action   string   `json:"action"`
	Targets  []string `json:"targets,omitempty"`
	Artifact string   `json:"artifact,omitempty"`
	Reason   string   `json:"reason,omitempty"`
	// CommandID is used when requesting a second-admin quorum approval challenge.
	CommandID string `json:"command_id,omitempty"`
	// PayloadSHA256 binds relay:send challenges to the exact trimmed payload bytes.
	PayloadSHA256 string `json:"payload_sha256,omitempty"`
}

// SessionRequest exchanges a verified Double 8-Digit TOTP challenge for a
// short-lived IP-bound read-only session token (never valid for serious commands).
type SessionRequest struct {
	ChallengeID string `json:"challenge_id"`
	Username    string `json:"username"`
	TOTP1       string `json:"totp1"`
	TOTP2       string `json:"totp2"`
}

// SeriousCommandRequest submits an ACL-gated serious command with fresh
// Double 8-Digit TOTP verification.
type SeriousCommandRequest struct {
	ChallengeID string   `json:"challenge_id"`
	Username    string   `json:"username"`
	TOTP1       string   `json:"totp1"`
	TOTP2       string   `json:"totp2"`
	Action      string   `json:"action"`
	Targets     []string `json:"targets"`
	Artifact    string   `json:"artifact"`
	Reason      string   `json:"reason"`
}

// ApproveCommandRequest submits a second distinct admin's Double 8-Digit TOTP
// approval for a pending dual-control mass command.
type ApproveCommandRequest struct {
	ChallengeID string `json:"challenge_id"`
	Username    string `json:"username"`
	TOTP1       string `json:"totp1"`
	TOTP2       string `json:"totp2"`
	CommandID   string `json:"command_id"`
}

// AgentRegisterRequest registers a remote CAU agent on a separate host.
type AgentRegisterRequest struct {
	AgentID      string `json:"agent_id"`
	Hostname     string `json:"hostname"`
	OS           string `json:"os"`
	Arch         string `json:"arch"`
	Group        string `json:"group"`
	Transport    string `json:"transport"`
	Version      string `json:"version,omitempty"`
	EnrollToken  string `json:"enroll_token,omitempty"`
	Timestamp    int64  `json:"timestamp"`
	Ed25519Pub   string `json:"ed25519_pub_b64"`
	PQPubKeyText string `json:"pq_pubkey_text"`
	SignatureB64 string `json:"signature_b64"`
}

// AgentPollRequest pulls quantum-encrypted pending serious commands for agent_id.
type AgentPollRequest struct {
	AgentID      string `json:"agent_id"`
	Timestamp    int64  `json:"timestamp"`
	SignatureB64 string `json:"signature_b64"`
}

// AgentAckRequest reports execution status of a serious command back to the dashboard.
type AgentAckRequest struct {
	AgentID      string `json:"agent_id"`
	CommandID    string `json:"command_id"`
	Status       string `json:"status"` // executed, failed
	Detail       string `json:"detail"`
	Timestamp    int64  `json:"timestamp"`
	SignatureB64 string `json:"signature_b64"`
}

func randomHexID(nbytes int) (string, error) {
	b := make([]byte, nbytes)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func agentMatchesTargets(a *RemoteAgent, targets []string) bool {
	if a == nil {
		return false
	}
	candidates := []string{a.AgentID}
	if a.Group != "" {
		candidates = append(candidates, a.Group+"/"+a.AgentID, a.Group)
	}
	for _, tgt := range targets {
		tgt = strings.TrimSpace(tgt)
		if tgt == "*" {
			return true
		}
		for _, c := range candidates {
			if targetMatchesPatterns(c, []string{tgt}) {
				return true
			}
		}
	}
	return false
}

// ── Client Helpers for Separate-Server / Cloudflare Tunnel Operators & Agents ─

// RequestChallenge requests a single-use Double 8-Digit TOTP challenge from a
// remote Management Dashboard (LAN, Internet, or Cloudflare Tunnel).
func RequestChallenge(ctx context.Context, baseURL string, req ChallengeRequest, cfID, cfSec string, client *http.Client) (*Challenge, error) {
	var out Challenge
	if err := postJSON(ctx, baseURL+"/api/v1/auth/challenge", "", cfID, cfSec, req, &out, client); err != nil {
		return nil, err
	}
	return &out, nil
}

// OpenZeroTrustReadSession completes a Double 8-Digit TOTP handshake to obtain
// a short-lived, IP-bound read-only session token (never valid for serious commands).
func OpenZeroTrustReadSession(ctx context.Context, baseURL, username, codeA, codeB, cfID, cfSec string, client *http.Client) (string, error) {
	ch, err := RequestChallenge(ctx, baseURL, ChallengeRequest{
		Username: username,
		Action:   "session:read",
	}, cfID, cfSec, client)
	if err != nil {
		return "", err
	}
	var resp struct {
		Token string `json:"token"`
	}
	err = postJSON(ctx, baseURL+"/api/v1/auth/session", "", cfID, cfSec, SessionRequest{
		ChallengeID: ch.ID,
		Username:    username,
		TOTP1:       codeA,
		TOTP2:       codeB,
	}, &resp, client)
	if err != nil {
		return "", err
	}
	return resp.Token, nil
}

// ExecuteSeriousCommand runs the full Zero-Trust Double 8-Digit TOTP challenge
// + command submission flow for mass_quarantine, mass_allow, quarantine, allow,
// isolate, or kill against a remote Management Dashboard.
func ExecuteSeriousCommand(ctx context.Context, baseURL, username, codeA, codeB, action string, targets []string, artifact, reason, cfID, cfSec string, client *http.Client) (*SeriousCommand, error) {
	perm, err := CommandPermission(action)
	if err != nil {
		return nil, err
	}
	ch, err := RequestChallenge(ctx, baseURL, ChallengeRequest{
		Username: username,
		Action:   perm,
		Targets:  targets,
		Artifact: artifact,
		Reason:   reason,
	}, cfID, cfSec, client)
	if err != nil {
		return nil, err
	}
	var cmd SeriousCommand
	err = postJSON(ctx, baseURL+"/api/v1/commands", "", cfID, cfSec, SeriousCommandRequest{
		ChallengeID: ch.ID,
		Username:    username,
		TOTP1:       codeA,
		TOTP2:       codeB,
		Action:      perm,
		Targets:     targets,
		Artifact:    artifact,
		Reason:      reason,
	}, &cmd, client)
	if err != nil {
		return nil, err
	}
	return &cmd, nil
}

// ApproveSeriousCommand performs second-admin Dual-Control Quorum approval
// using that admin's own independent Double 8-Digit TOTP challenge.
func ApproveSeriousCommand(ctx context.Context, baseURL, username, codeA, codeB, commandID, cfID, cfSec string, client *http.Client) (*SeriousCommand, error) {
	ch, err := RequestChallenge(ctx, baseURL, ChallengeRequest{
		Username:  username,
		Action:    "command:approve",
		CommandID: commandID,
	}, cfID, cfSec, client)
	if err != nil {
		return nil, err
	}
	var cmd SeriousCommand
	err = postJSON(ctx, baseURL+"/api/v1/commands/approve", "", cfID, cfSec, ApproveCommandRequest{
		ChallengeID: ch.ID,
		Username:    username,
		TOTP1:       codeA,
		TOTP2:       codeB,
		CommandID:   commandID,
	}, &cmd, client)
	if err != nil {
		return nil, err
	}
	return &cmd, nil
}

// RegisterRemoteAgent enrolls a remote CAU agent running on a separate server
// or device so it can receive quantum-encrypted serious commands over LAN,
// public Internet, or Cloudflare Tunnel.
func RegisterRemoteAgent(ctx context.Context, baseURL, agentID, hostname, osName, arch, group, transport string, signPriv ed25519.PrivateKey, pqPub *PublicKey, cfID, cfSec string, client *http.Client) error {
	return RegisterRemoteAgentWithToken(ctx, baseURL, agentID, hostname, osName, arch, group, transport, "", "", signPriv, pqPub, cfID, cfSec, client)
}

func lpField(s string) string {
	return strconv.Itoa(len(s)) + ":" + s
}

func registerCanonicalMsg(agentID string, ts int64, pqPubText, group, enrollToken string) string {
	pqSum := sha256.Sum256([]byte(pqPubText))
	tokSum := sha256.Sum256([]byte(strings.TrimSpace(enrollToken)))
	return fmt.Sprintf("register|v2|%s|%d|%x|%s|%x", lpField(agentID), ts, pqSum, lpField(strings.TrimSpace(group)), tokSum)
}

func pollRespCanonicalMsg(agentID string, respTS int64, envB64 string) string {
	envSum := sha256.Sum256([]byte(envB64))
	return fmt.Sprintf("poll-resp|%s|%d|%x", lpField(agentID), respTS, envSum)
}

func ackCanonicalMsg(agentID, cmdID, status, detail string, ts int64) string {
	detSum := sha256.Sum256([]byte(detail))
	return fmt.Sprintf("ack|v2|%s|%s|%s|%x|%d", lpField(agentID), lpField(cmdID), lpField(status), detSum, ts)
}

// RegisterRemoteAgentWithToken enrolls a remote CAU agent presenting a
// Zero-Trust onboarding enrollment token and agent version metadata.
func RegisterRemoteAgentWithToken(ctx context.Context, baseURL, agentID, hostname, osName, arch, group, transport, version, enrollToken string, signPriv ed25519.PrivateKey, pqPub *PublicKey, cfID, cfSec string, client *http.Client) error {
	if len(signPriv) != ed25519.PrivateKeySize || pqPub == nil {
		return ErrBadKey
	}
	pqText := string(pqPub.MarshalText())
	ts := time.Now().UTC().Unix()
	msg := registerCanonicalMsg(agentID, ts, pqText, group, enrollToken)
	sig := ed25519.Sign(signPriv, []byte(msg))
	pubBytes := signPriv.Public().(ed25519.PublicKey)
	return postJSON(ctx, baseURL+"/api/v1/agents/register", "", cfID, cfSec, AgentRegisterRequest{
		AgentID:      agentID,
		Hostname:     hostname,
		OS:           osName,
		Arch:         arch,
		Group:        group,
		Transport:    transport,
		Version:      version,
		EnrollToken:  enrollToken,
		Timestamp:    ts,
		Ed25519Pub:   base64.StdEncoding.EncodeToString(pubBytes),
		PQPubKeyText: pqText,
		SignatureB64: base64.StdEncoding.EncodeToString(sig),
	}, nil, client)
}

// PollEncryptedCommands authenticates the remote agent with Ed25519 and
// decrypts any queued serious commands sealed to the agent's ML-KEM-1024+X25519 key.
func PollEncryptedCommands(ctx context.Context, baseURL, agentID string, signPriv ed25519.PrivateKey, pqPriv *PrivateKey, cfID, cfSec string, client *http.Client) ([]SeriousCommand, error) {
	return PollEncryptedCommandsVerified(ctx, baseURL, agentID, signPriv, pqPriv, nil, cfID, cfSec, client)
}

// PollEncryptedCommandsVerified additionally requires the response envelope to
// carry a valid Ed25519 signature from boardSignPub (preventing MITM command
// injection over HTTP or InsecureTLS). Callers MUST pin boardSignPub out of
// band; never TOFU-trust the inline board_ed25519_pub response field.
func PollEncryptedCommandsVerified(ctx context.Context, baseURL, agentID string, signPriv ed25519.PrivateKey, pqPriv *PrivateKey, boardSignPub ed25519.PublicKey, cfID, cfSec string, client *http.Client) ([]SeriousCommand, error) {
	if len(signPriv) != ed25519.PrivateKeySize || pqPriv == nil {
		return nil, ErrBadKey
	}
	ts := time.Now().UTC().Unix()
	msg := fmt.Sprintf("poll|%s|%d", agentID, ts)
	sig := ed25519.Sign(signPriv, []byte(msg))
	var env struct {
		PQEnvelopeB64   string `json:"pq_envelope_b64"`
		ServerTimestamp int64  `json:"server_timestamp"`
		BoardEd25519Pub string `json:"board_ed25519_pub"`
		ServerSigB64    string `json:"server_sig_b64"`
	}
	if err := postJSON(ctx, baseURL+"/api/v1/agents/poll", "", cfID, cfSec, AgentPollRequest{
		AgentID:      agentID,
		Timestamp:    ts,
		SignatureB64: base64.StdEncoding.EncodeToString(sig),
	}, &env, client); err != nil {
		return nil, err
	}
	if len(boardSignPub) == ed25519.PublicKeySize {
		if env.ServerTimestamp == 0 || !verifySignedTimestamp(env.ServerTimestamp, time.Now()) {
			return nil, errors.New("pqicmp: stale or missing board signature timestamp on poll response")
		}
		serverSig, serr := base64.StdEncoding.DecodeString(strings.TrimSpace(env.ServerSigB64))
		if serr != nil || len(serverSig) != ed25519.SignatureSize {
			return nil, errors.New("pqicmp: missing or invalid board Ed25519 signature on poll response")
		}
		respMsg := pollRespCanonicalMsg(agentID, env.ServerTimestamp, env.PQEnvelopeB64)
		if !ed25519.Verify(boardSignPub, []byte(respMsg), serverSig) {
			return nil, errors.New("pqicmp: board Ed25519 signature verification failed on poll response")
		}
	}
	sealed, err := base64.StdEncoding.DecodeString(env.PQEnvelopeB64)
	if err != nil {
		return nil, err
	}
	plain, err := Open(pqPriv, nil, []byte(agentCommandsAAD+"|"+agentID), sealed)
	if err != nil {
		return nil, err
	}
	var cmds []SeriousCommand
	if err := json.Unmarshal(plain, &cmds); err != nil {
		return nil, err
	}
	return cmds, nil
}

// AckRemoteCommand sends a signed command execution receipt back to the dashboard.
func AckRemoteCommand(ctx context.Context, baseURL, agentID, commandID, status, detail string, signPriv ed25519.PrivateKey, cfID, cfSec string, client *http.Client) error {
	ts := time.Now().UTC().Unix()
	msg := ackCanonicalMsg(agentID, commandID, status, detail, ts)
	sig := ed25519.Sign(signPriv, []byte(msg))
	return postJSON(ctx, baseURL+"/api/v1/agents/ack", "", cfID, cfSec, AgentAckRequest{
		AgentID:      agentID,
		CommandID:    commandID,
		Status:       status,
		Detail:       detail,
		Timestamp:    ts,
		SignatureB64: base64.StdEncoding.EncodeToString(sig),
	}, nil, client)
}

func postJSON(ctx context.Context, endpoint, token, cfID, cfSec string, body any, out any, client *http.Client) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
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
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxEnvelopeBytes))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errObj struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(respBytes, &errObj) == nil && errObj.Error != "" {
			return fmt.Errorf("pqicmp: HTTP %d: %s", resp.StatusCode, errObj.Error)
		}
		return fmt.Errorf("pqicmp: HTTP %d from %s", resp.StatusCode, endpoint)
	}
	if out != nil {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return fmt.Errorf("pqicmp: decode response from %s: %w", endpoint, err)
		}
	}
	return nil
}

func verifySignedTimestamp(ts int64, now time.Time) bool {
	diff := now.UTC().Unix() - ts
	if diff < 0 {
		diff = -diff
	}
	return diff <= int64(agentSigWindow/time.Second)
}

func constantTimeTokenMatch(a, b string) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func formatTargetsScope(targets []string) string {
	return strconv.Itoa(len(targets)) + ":" + strings.Join(targets, ",")
}
