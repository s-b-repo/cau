package pqicmp

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// DeployMode selects the network exposure profile for first-time deployment.
type DeployMode string

const (
	DeployModeCloudflare DeployMode = "cloudflare"
	DeployModeLAN        DeployMode = "lan"
	DeployModeInternet   DeployMode = "internet"
)

// DeployOptions configures a secure, fail-closed, idempotent first-time
// deployment of the CAU Zero-Trust Post-Quantum Management Dashboard.
type DeployOptions struct {
	Dir             string     // target state directory (created 0700)
	Mode            DeployMode // cloudflare (default), lan, or internet
	Hostname        string     // public FQDN (cloudflare) or server IP/hostname (lan/internet)
	TunnelID        string     // optional named Cloudflare Tunnel UUID
	HTTPAddr        string     // default 127.0.0.1:8443 (cloudflare) or 0.0.0.0:8443 (lan/internet)
	Transport       string     // default none (cloudflare), icmp (lan), udp (internet)
	ListenAddr      string     // default 0.0.0.0 (icmp) or 0.0.0.0:9443 (udp)
	BinaryPath      string     // installed cau binary path for systemd unit (default /usr/local/bin/cau)
	ServiceUser     string     // dedicated OS user for systemd unit (default cau-dash)
	Admins          []string   // initial Zero-Trust admin usernames (2 required when Quorum==2)
	Quorum          int        // dual-control quorum for mass_quarantine/mass_allow (1 or 2)
	AllowedCIDRs    []string   // optional source IP CIDRs restricting admin access
	RequireCFAccess bool       // enforce Cf-Access-Jwt-Assertion in addition to CAU Double-TOTP
	CFAccessAud     string     // Cloudflare Access application AUD tag
	Force           bool       // overwrite existing key/ACL only if explicitly requested
}

// DeployResult summarizes all generated artifacts without exposing secrets.
type DeployResult struct {
	Mode              DeployMode `json:"mode"`
	StateDir          string     `json:"state_dir"`
	PublicKeyPath     string     `json:"public_key_path"`
	PrivateKeyPath    string     `json:"private_key_path"`
	PublicKeySHA256   string     `json:"public_key_sha256"`
	ACLPath           string     `json:"acl_path"`
	EnrollmentPath    string     `json:"enrollment_path"`
	AuditLogPath      string     `json:"audit_log_path"`
	AlertsLogPath     string     `json:"alerts_log_path"`
	SystemdUnitPath   string     `json:"systemd_unit_path"`
	CloudflareYMLPath string     `json:"cloudflare_yml_path,omitempty"`
	CloudflareUnit    string     `json:"cloudflare_unit_path,omitempty"`
	AgentBundleDir    string     `json:"agent_bundle_dir"`
	Admins            []string   `json:"admins"`
	Quorum            int        `json:"quorum"`
	CipherSuite       string     `json:"cipher_suite"`
	CreatedAt         time.Time  `json:"created_at"`
}

// DeployFirstTime provisions a complete, hardened, first-time Zero-Trust
// Post-Quantum Management Dashboard state directory, hybrid PQ keys, default-deny
// ACL with Double 8-Digit TOTP enrollment URIs, systemd service units,
// Cloudflare Tunnel config (in cloudflare mode), and remote agent bundle.
func DeployFirstTime(opts DeployOptions) (*DeployResult, error) {
	if strings.TrimSpace(opts.Dir) == "" {
		return nil, errors.New("pqicmp deploy: --dir is required")
	}
	mode := opts.Mode
	if mode == "" {
		mode = DeployModeCloudflare
	}
	switch mode {
	case DeployModeCloudflare, DeployModeLAN, DeployModeInternet:
	default:
		return nil, fmt.Errorf("pqicmp deploy: unsupported mode %q (use cloudflare, lan, or internet)", mode)
	}

	quorum := opts.Quorum
	if quorum <= 0 {
		quorum = 1
	}
	if quorum > 2 {
		return nil, errors.New("pqicmp deploy: --quorum must be 1 or 2")
	}

	admins := make([]string, 0, len(opts.Admins))
	seenAdmin := map[string]bool{}
	for _, a := range opts.Admins {
		a = strings.TrimSpace(a)
		if a != "" && !seenAdmin[a] {
			seenAdmin[a] = true
			admins = append(admins, a)
		}
	}
	if len(admins) == 0 {
		return nil, errors.New("pqicmp deploy: at least one --admin username is required")
	}
	if quorum >= 2 && len(admins) < 2 {
		return nil, errors.New("pqicmp deploy: --quorum 2 requires at least two distinct admins (--admin and --admin2) to avoid self-lockout")
	}

	hostname := strings.TrimSpace(opts.Hostname)
	if hostname == "" {
		if mode == DeployModeCloudflare {
			hostname = "cau-dashboard.example.com"
		} else {
			hostname = "127.0.0.1"
		}
	}
	httpAddr := strings.TrimSpace(opts.HTTPAddr)
	if httpAddr == "" {
		if mode == DeployModeCloudflare {
			// Bind strictly to loopback so ALL external traffic must enter via cloudflared.
			httpAddr = "127.0.0.1:8443"
		} else {
			httpAddr = "0.0.0.0:8443"
		}
	}
	transport := strings.TrimSpace(opts.Transport)
	if transport == "" {
		switch mode {
		case DeployModeCloudflare:
			transport = "none"
		case DeployModeLAN:
			transport = "icmp"
		case DeployModeInternet:
			transport = "udp"
		}
	}
	listenAddr := strings.TrimSpace(opts.ListenAddr)
	if listenAddr == "" {
		switch strings.ToLower(transport) {
		case "icmp":
			listenAddr = "0.0.0.0"
		case "icmp6":
			listenAddr = "::"
		case "udp":
			listenAddr = "0.0.0.0:9443"
		}
	}
	binPath := strings.TrimSpace(opts.BinaryPath)
	if binPath == "" {
		binPath = "/usr/local/bin/cau"
	}
	svcUser := strings.TrimSpace(opts.ServiceUser)
	if svcUser == "" {
		svcUser = "cau-dash"
	}

	absDir, err := filepath.Abs(opts.Dir)
	if err != nil {
		return nil, err
	}
	privPath := filepath.Join(absDir, "dashboard.key")
	pubPath := filepath.Join(absDir, "dashboard.pub")
	aclPath := filepath.Join(absDir, "acl.json")
	enrollPath := filepath.Join(absDir, "enrollment-uris.txt")
	logsDir := filepath.Join(absDir, "logs")
	systemdDir := filepath.Join(absDir, "systemd")
	agentDir := filepath.Join(absDir, "agent-bundle")

	if !opts.Force {
		for _, p := range []string{privPath, aclPath} {
			if _, err := os.Stat(p); err == nil {
				return nil, fmt.Errorf("pqicmp deploy: %s already exists (refusing to overwrite existing keys/ACL; pass --force to replace)", p)
			}
		}
	}

	for _, d := range []struct {
		p    string
		perm os.FileMode
	}{
		{absDir, 0o700},
		{logsDir, 0o700},
		{systemdDir, 0o755},
		{agentDir, 0o755},
	} {
		if err := os.MkdirAll(d.p, d.perm); err != nil {
			return nil, fmt.Errorf("pqicmp deploy: mkdir %s: %w", d.p, err)
		}
		if err := os.Chmod(d.p, d.perm); err != nil {
			return nil, fmt.Errorf("pqicmp deploy: chmod %s: %w", d.p, err)
		}
	}

	// 1. Generate hybrid ML-KEM-1024 + X25519 key pair.
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	pubBytes := pub.MarshalText()
	pubSum := sha256.Sum256(pubBytes)
	pubHash := hex.EncodeToString(pubSum[:])
	if err := WriteKeyFile(privPath, priv.MarshalText(), 0o600); err != nil {
		return nil, fmt.Errorf("pqicmp deploy: write private key: %w", err)
	}
	if err := WriteKeyFile(pubPath, pubBytes, 0o644); err != nil {
		return nil, fmt.Errorf("pqicmp deploy: write public key: %w", err)
	}

	// 2. Initialize default-deny Zero-Trust ACL & enroll admins with Double 8-Digit TOTP.
	acl := NewACLPolicy(quorum)
	var enrollBuf strings.Builder
	enrollBuf.WriteString("# CAU Zero-Trust Double 8-Digit TOTP First-Time Enrollment\n")
	enrollBuf.WriteString("# SECURITY WARNING: Scan Layer 1 and Layer 2 onto TWO SEPARATE physical\n")
	enrollBuf.WriteString("# authenticator devices, verify login, then permanently shred this file:\n")
	enrollBuf.WriteString("#   shred -u " + enrollPath + "\n\n")
	for _, admin := range admins {
		u, err := acl.AddUser(admin, RoleAdmin, []string{"*"}, opts.AllowedCIDRs, nil)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&enrollBuf, "[admin: %s]\n", u.Username)
		fmt.Fprintf(&enrollBuf, "Layer 1 (Device A): %s\n", OTPAuthURI("CAU-ZeroTrust", u.Username, "L1", u.SeedA, u.TOTPAlgo))
		fmt.Fprintf(&enrollBuf, "Layer 2 (Device B): %s\n\n", OTPAuthURI("CAU-ZeroTrust", u.Username, "L2", u.SeedB, u.TOTPAlgo))
	}
	if err := acl.SaveACLFile(aclPath); err != nil {
		return nil, fmt.Errorf("pqicmp deploy: save ACL: %w", err)
	}
	if err := os.WriteFile(enrollPath, []byte(enrollBuf.String()), 0o600); err != nil {
		return nil, fmt.Errorf("pqicmp deploy: write enrollment file: %w", err)
	}

	// 3. Generate hardened systemd unit for cau-dashboard.service.
	auditPath := filepath.Join(logsDir, "audit.jsonl")
	alertsPath := filepath.Join(logsDir, "alerts.jsonl")
	dashUnitPath := filepath.Join(systemdDir, "cau-dashboard.service")
	dashUnit := renderDashboardSystemd(binPath, svcUser, absDir, logsDir, privPath, aclPath, auditPath, alertsPath, httpAddr, transport, listenAddr, mode, hostname, opts.TunnelID, opts.CFAccessAud, opts.RequireCFAccess)
	if err := os.WriteFile(dashUnitPath, []byte(dashUnit), 0o644); err != nil {
		return nil, fmt.Errorf("pqicmp deploy: write dashboard unit: %w", err)
	}

	res := &DeployResult{
		Mode:            mode,
		StateDir:        absDir,
		PublicKeyPath:   pubPath,
		PrivateKeyPath:  privPath,
		PublicKeySHA256: pubHash,
		ACLPath:         aclPath,
		EnrollmentPath:  enrollPath,
		AuditLogPath:    auditPath,
		AlertsLogPath:   alertsPath,
		SystemdUnitPath: dashUnitPath,
		AgentBundleDir:  agentDir,
		Admins:          admins,
		Quorum:          quorum,
		CipherSuite:     CipherSuite,
		CreatedAt:       time.Now().UTC(),
	}

	// 4. Generate Cloudflare Tunnel ingress YAML & systemd unit when in cloudflare mode.
	if mode == DeployModeCloudflare {
		cfYMLPath := filepath.Join(absDir, "cloudflared-cau.yml")
		cfUnitPath := filepath.Join(systemdDir, "cloudflared-cau.service")
		cfYML := GenerateCloudflaredConfig(hostname, opts.TunnelID, "http://"+httpAddr, "")
		if err := os.WriteFile(cfYMLPath, []byte(cfYML), 0o644); err != nil {
			return nil, fmt.Errorf("pqicmp deploy: write cloudflared config: %w", err)
		}
		cfUnit := GenerateCloudflaredSystemd(cfYMLPath)
		if err := os.WriteFile(cfUnitPath, []byte(cfUnit), 0o644); err != nil {
			return nil, fmt.Errorf("pqicmp deploy: write cloudflared unit: %w", err)
		}
		res.CloudflareYMLPath = cfYMLPath
		res.CloudflareUnit = cfUnitPath
	}

	// 5. Generate portable Agent Onboarding Bundle (public key + env + commands).
	agentPub := filepath.Join(agentDir, "dashboard.pub")
	if err := os.WriteFile(agentPub, pubBytes, 0o644); err != nil {
		return nil, err
	}
	agentTarget := hostname
	agentTransport := transport
	if mode == DeployModeCloudflare {
		agentTarget = "https://" + strings.TrimPrefix(strings.TrimPrefix(hostname, "https://"), "http://")
		agentTransport = "https"
	} else if strings.EqualFold(transport, "udp") && !strings.Contains(agentTarget, ":") {
		agentTarget = hostname + ":9443"
	}
	agentEnv := fmt.Sprintf(`# CAU Remote Agent — Post-Quantum Management Dashboard Configuration
# Copy this folder (agent-bundle/) to any Linux, Windows, macOS, or Android device.
# Only dashboard.pub is included (NO private keys or TOTP seeds).
CAU_PQ_TARGET=%s
CAU_PQ_TRANSPORT=%s
CAU_PQ_CHANNELS=4
CAU_PQ_PUBKEY_SHA256=%s
`, agentTarget, agentTransport, pubHash)
	if err := os.WriteFile(filepath.Join(agentDir, "agent.env"), []byte(agentEnv), 0o644); err != nil {
		return nil, err
	}
	agentGuide := fmt.Sprintf(`# CAU Remote Agent Onboarding (Separate Device / Server)
# Dashboard Mode: %s | Cipher: %s | FEC: 4-packet QUIC 3+1 XOR (1-of-4 resilient)
# Public Key SHA-256: %s

## Linux / macOS / Android (Termux):
cau defend --pq-icmp-target %s --pq-icmp-pubkey ./dashboard.pub --pq-icmp-transport %s --pq-icmp-channels 4

## Windows (PowerShell):
.\cau.exe defend --pq-icmp-target %s --pq-icmp-pubkey .\dashboard.pub --pq-icmp-transport %s --pq-icmp-channels 4

## Test Connectivity (One-Shot Quantum-Encrypted Alert):
cau pq-icmp send --target %s --pubkey ./dashboard.pub --transport %s --channels 4 --message '{"rule":"deploy.smoke","status":"ok"}'
`, mode, CipherSuite, pubHash, agentTarget, agentTransport, agentTarget, agentTransport, agentTarget, agentTransport)
	if err := os.WriteFile(filepath.Join(agentDir, "README.txt"), []byte(agentGuide), 0o644); err != nil {
		return nil, err
	}

	// 6. Write non-secret deployment manifest (mode 0600).
	manifestBytes, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(absDir, "deployment-manifest.json"), append(manifestBytes, '\n'), 0o600); err != nil {
		return nil, err
	}
	return res, nil
}

func renderDashboardSystemd(binPath, user, stateDir, logsDir, privPath, aclPath, auditPath, alertsPath, httpAddr, transport, listenAddr string, mode DeployMode, hostname, tunnelID, cfAud string, requireCF bool) string {
	args := []string{
		binPath, "pq-icmp", "dashboard",
		"--key", privPath,
		"--acl", aclPath,
		"--state", filepath.Join(stateDir, "state.json"),
		"--audit-log", auditPath,
		"--log", alertsPath,
		"--http", httpAddr,
		"--transport", transport,
	}
	if listenAddr != "" && !strings.EqualFold(transport, "none") {
		args = append(args, "--listen", listenAddr)
	}
	if mode == DeployModeCloudflare {
		args = append(args, "--cf-tunnel-hostname", hostname)
		if tunnelID != "" {
			args = append(args, "--cf-tunnel-id", tunnelID)
		}
		if cfAud != "" {
			args = append(args, "--cf-access-aud", cfAud)
		}
		if requireCF {
			args = append(args, "--cf-require-access")
		}
	}
	caps := "CapabilityBoundingSet=\nAmbientCapabilities="
	if strings.EqualFold(transport, "icmp") || strings.EqualFold(transport, "icmp6") {
		caps = "CapabilityBoundingSet=CAP_NET_RAW\nAmbientCapabilities=CAP_NET_RAW"
	}
	return fmt.Sprintf(`[Unit]
Description=CAU Zero-Trust Post-Quantum Management Dashboard
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=%s
Group=%s
ExecStart=%s
Restart=on-failure
RestartSec=3s
UMask=0077
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictRealtime=true
LockPersonality=true
ReadOnlyPaths=%s
ReadWritePaths=%s %s
%s

[Install]
WantedBy=multi-user.target
`, user, user, strings.Join(args, " "), privPath, stateDir, logsDir, caps)
}
