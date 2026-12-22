package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/s-b-repo/cau/internal/pqicmp"
	"github.com/s-b-repo/cau/internal/report"
	"github.com/s-b-repo/cau/internal/safefs"
)

func pqicmpUsage(w io.Writer) {
	fmt.Fprint(w, `Usage: cau pq-icmp <subcommand> [flags]

Post-quantum encrypted (ML-KEM-1024 + X25519 + HKDF-SHA256 + AES-256-GCM)
multi-channel ICMP / Cloudflare Tunnel alert transport and True Zero-Trust
Management Dashboard API with:
  - QUIC-style 4-packet Forward Error Correction (3 data + 1 XOR parity;
    any 1 of 4 packets dropped/corrupted still recovers 100% losslessly)
  - Double 8-Digit TOTP Passwordless Verification (Fail-Anywhere-Restart,
    single-use codes, NIST rate limiting) for all serious commands
    (mass_quarantine, mass_allow, quarantine, allow, isolate, kill)
  - Deny-by-default Role & Agent-Scoped ACL with optional 2-admin quorum
  - Separate-server LAN / Internet / Cloudflare Tunnel (cloudflared) support

Subcommands:
  keygen     generate a hybrid ML-KEM-1024 + X25519 key pair (.key / .pub)
  acl        manage True Zero-Trust ACL users & Double 8-Digit TOTP seeds (init|add-user|list|revoke|code)
  dashboard  run the quantum-encrypted Zero-Trust Management Dashboard & API
  agent      run the persistent Zero-Trust remote agent daemon (register, poll & execute PQ-encrypted commands)
  send       send a quantum-encrypted alert over multi-channel ICMP, UDP-ICMP, or HTTPS/Cloudflare Tunnel
  fetch      fetch alerts from a remote dashboard with end-to-end quantum encryption
  command    authorize and dispatch a serious command (mass_quarantine, mass_allow, etc.) via Double 8-Digit TOTP
  tunnel     generate Cloudflare Tunnel (cloudflared) ingress YAML & systemd unit for a separate dashboard server
  deploy     automated, fail-closed first-time Zero-Trust server deployment (keys, ACL, TOTP URIs, systemd, Cloudflare Tunnel, agent bundle)

Examples:
  cau pq-icmp deploy --dir /etc/cau/dashboard --mode cloudflare --hostname dash.example.com --admin alice --admin2 bob --quorum 2
  cau pq-icmp keygen --out dashboard
  cau pq-icmp acl init --file acl.json --quorum 2
  cau pq-icmp acl add-user --file acl.json --user alice --role admin --agents "*"
  cau pq-icmp dashboard --key dashboard.key --acl acl.json --http 0.0.0.0:8443 --cf-tunnel-hostname dash.example.com
  cau pq-icmp send --target https://dash.example.com --pubkey dashboard.pub --transport https --channels 4 --message '{"rule":"test"}'
  cau pq-icmp command --url https://dash.example.com --user alice --totp1 12345678 --totp2 87654321 --action mass_quarantine --targets "workstations/*" --artifact "sha256:..." --reason "IR-42"
  cau pq-icmp tunnel config --hostname dash.example.com --service http://127.0.0.1:8443
`)
}

func cmdPQICMP(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		pqicmpUsage(stderr)
		return report.ExitUsage
	}
	switch args[0] {
	case "keygen":
		return cmdPQICMPKeygen(args[1:], stdout, stderr)
	case "acl":
		return cmdPQICMPACL(args[1:], stdout, stderr)
	case "dashboard":
		return cmdPQICMPDashboard(args[1:], stdout, stderr)
	case "agent":
		return cmdPQICMPAgent(args[1:], stdout, stderr)
	case "send":
		return cmdPQICMPSend(args[1:], stdout, stderr)
	case "fetch":
		return cmdPQICMPFetch(args[1:], stdout, stderr)
	case "command":
		return cmdPQICMPCommand(args[1:], stdout, stderr)
	case "tunnel":
		return cmdPQICMPTunnel(args[1:], stdout, stderr)
	case "deploy":
		return cmdPQICMPDeploy(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		pqicmpUsage(stdout)
		return report.ExitOK
	default:
		fmt.Fprintf(stderr, "[ERROR] pq-icmp: unknown subcommand %q\n\n", args[0])
		pqicmpUsage(stderr)
		return report.ExitUsage
	}
}

func cmdPQICMPKeygen(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pq-icmp keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outPrefix := fs.String("out", "cau-pqicmp", "output file prefix (writes <prefix>.key [0600] and <prefix>.pub [0644])")
	if err := fs.Parse(interspersed(fs, args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return report.ExitOK
		}
		return report.ExitUsage
	}

	priv, pub, err := pqicmp.GenerateKeyPair()
	if err != nil {
		fmt.Fprintf(stderr, "[ERROR] %v\n", err)
		return report.ExitRunFailed
	}
	privPath := *outPrefix + ".key"
	pubPath := *outPrefix + ".pub"
	if err := pqicmp.WriteKeyFile(privPath, priv.MarshalText(), 0o600); err != nil {
		fmt.Fprintf(stderr, "[ERROR] write private key: %v\n", err)
		return report.ExitRunFailed
	}
	if err := pqicmp.WriteKeyFile(pubPath, pub.MarshalText(), 0o644); err != nil {
		fmt.Fprintf(stderr, "[ERROR] write public key: %v\n", err)
		return report.ExitRunFailed
	}
	fmt.Fprintf(stdout, "Generated hybrid post-quantum key pair (%s)\n  private: %s (mode 0600)\n  public:  %s\n",
		pqicmp.CipherSuite, privPath, pubPath)
	return report.ExitOK
}

func cmdPQICMPACL(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "Usage: cau pq-icmp acl <init|add-user|list|revoke|code> [flags]")
		return report.ExitUsage
	}
	switch args[0] {
	case "init":
		return cmdPQICMPACLInit(args[1:], stdout, stderr)
	case "add-user":
		return cmdPQICMPACLAddUser(args[1:], stdout, stderr)
	case "list":
		return cmdPQICMPACLList(args[1:], stdout, stderr)
	case "revoke":
		return cmdPQICMPACLRevoke(args[1:], stdout, stderr)
	case "code":
		return cmdPQICMPACLCode(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		fmt.Fprintln(stdout, "Usage: cau pq-icmp acl <init|add-user|list|revoke|code> [flags]")
		return report.ExitOK
	default:
		fmt.Fprintf(stderr, "[ERROR] pq-icmp acl: unknown subcommand %q (use init, add-user, list, revoke, or code)\n", args[0])
		return report.ExitUsage
	}
}

func cmdPQICMPACLInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pq-icmp acl init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	filePath := fs.String("file", "cau-acl.json", "output ACL policy path (mode 0600)")
	quorum := fs.Int("quorum", 1, "dual-control approvals required for mass_quarantine/mass_allow (1 or 2)")
	if err := fs.Parse(interspersed(fs, args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return report.ExitOK
		}
		return report.ExitUsage
	}
	pol := pqicmp.NewACLPolicy(*quorum)
	if err := pol.SaveACLFile(*filePath); err != nil {
		fmt.Fprintf(stderr, "[ERROR] save ACL: %v\n", err)
		return report.ExitRunFailed
	}
	fmt.Fprintf(stdout, "Initialized default-deny Zero-Trust ACL at %s (mode 0600, mass-command quorum=%d)\n", *filePath, pol.MassCommandQuorum)
	return report.ExitOK
}

func cmdPQICMPACLAddUser(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pq-icmp acl add-user", flag.ContinueOnError)
	fs.SetOutput(stderr)
	filePath := fs.String("file", "cau-acl.json", "ACL policy path")
	user := fs.String("user", "", "operator username")
	role := fs.String("role", "responder", "role: viewer, auditor, responder, or admin")
	agents := fs.String("agents", "", "comma-separated allowed agent patterns (e.g. 'workstations/*' or '*')")
	cidrs := fs.String("cidrs", "", "optional comma-separated allowed source IP CIDRs (e.g. '10.0.0.0/8,192.168.1.0/24')")
	issuer := fs.String("issuer", "CAU-ZeroTrust", "TOTP provisioning issuer label")
	if err := fs.Parse(interspersed(fs, args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return report.ExitOK
		}
		return report.ExitUsage
	}
	pol, err := pqicmp.LoadACLFile(*filePath)
	if err != nil {
		fmt.Fprintf(stderr, "[ERROR] load ACL: %v\n", err)
		return report.ExitRunFailed
	}
	u, err := pol.AddUser(*user, pqicmp.Role(*role), splitTargets(*agents), splitTargets(*cidrs), nil)
	if err != nil {
		fmt.Fprintf(stderr, "[ERROR] %v\n", err)
		return report.ExitUsage
	}
	if err := pol.SaveACLFile(*filePath); err != nil {
		fmt.Fprintf(stderr, "[ERROR] save ACL: %v\n", err)
		return report.ExitRunFailed
	}
	fmt.Fprintf(stdout, "Enrolled Zero-Trust passwordless user %q (role=%s, agents=%v)\n", u.Username, u.Role, u.AllowedAgents)
	fmt.Fprintf(stdout, "Enroll Layer 1 and Layer 2 on TWO SEPARATE authenticator devices (8-digit, 30s, %s):\n", u.TOTPAlgo)
	fmt.Fprintf(stdout, "  Layer 1 URI: %s\n", pqicmp.OTPAuthURI(*issuer, u.Username, "L1", u.SeedA, u.TOTPAlgo))
	fmt.Fprintf(stdout, "  Layer 2 URI: %s\n", pqicmp.OTPAuthURI(*issuer, u.Username, "L2", u.SeedB, u.TOTPAlgo))
	return report.ExitOK
}

func cmdPQICMPACLList(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pq-icmp acl list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	filePath := fs.String("file", "cau-acl.json", "ACL policy path")
	if err := fs.Parse(interspersed(fs, args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return report.ExitOK
		}
		return report.ExitUsage
	}
	pol, err := pqicmp.LoadACLFile(*filePath)
	if err != nil {
		fmt.Fprintf(stderr, "[ERROR] load ACL: %v\n", err)
		return report.ExitRunFailed
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(pol.UsersList())
	return report.ExitOK
}

func cmdPQICMPACLRevoke(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pq-icmp acl revoke", flag.ContinueOnError)
	fs.SetOutput(stderr)
	filePath := fs.String("file", "cau-acl.json", "ACL policy path")
	user := fs.String("user", "", "operator username to disable immediately")
	if err := fs.Parse(interspersed(fs, args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return report.ExitOK
		}
		return report.ExitUsage
	}
	pol, err := pqicmp.LoadACLFile(*filePath)
	if err != nil {
		fmt.Fprintf(stderr, "[ERROR] load ACL: %v\n", err)
		return report.ExitRunFailed
	}
	if err := pol.Revoke(*user); err != nil {
		fmt.Fprintf(stderr, "[ERROR] %v\n", err)
		return report.ExitUsage
	}
	if err := pol.SaveACLFile(*filePath); err != nil {
		fmt.Fprintf(stderr, "[ERROR] save ACL: %v\n", err)
		return report.ExitRunFailed
	}
	fmt.Fprintf(stdout, "Revoked user %q in %s\n", *user, *filePath)
	return report.ExitOK
}

func cmdPQICMPACLCode(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pq-icmp acl code", flag.ContinueOnError)
	fs.SetOutput(stderr)
	seed := fs.String("seed", "", "Base32 TOTP seed (or read from --seed-env)")
	seedEnv := fs.String("seed-env", "", "environment variable holding the Base32 TOTP seed")
	algo := fs.String("algo", pqicmp.TOTPDefaultAlgo, "HMAC algorithm: SHA256 or SHA1")
	if err := fs.Parse(interspersed(fs, args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return report.ExitOK
		}
		return report.ExitUsage
	}
	s := *seed
	if s == "" && *seedEnv != "" {
		s = os.Getenv(*seedEnv)
	}
	code, step, err := pqicmp.GenerateTOTP(s, time.Now(), *algo)
	if err != nil {
		fmt.Fprintf(stderr, "[ERROR] %v\n", err)
		return report.ExitUsage
	}
	fmt.Fprintf(stdout, "%s (step=%d, period=30s)\n", code, step)
	return report.ExitOK
}

func openPQICMPTransport(kind, listenAddr, token, cfID, cfSec string) (pqicmp.PacketTransport, error) {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "", "icmp", "icmp4":
		return pqicmp.OpenRawICMP(listenAddr, false)
	case "icmp6":
		return pqicmp.OpenRawICMP(listenAddr, true)
	case "udp":
		return pqicmp.OpenUDPICMP(listenAddr)
	case "https", "http", "cloudflare":
		return pqicmp.NewHTTPSFECTransport(pqicmp.HTTPSFECOptions{
			APIToken:    token,
			CFAccessID:  cfID,
			CFAccessSec: cfSec,
		}), nil
	default:
		return nil, fmt.Errorf("unsupported transport %q (use icmp, icmp6, udp, or https)", kind)
	}
}

func splitTargets(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func cmdPQICMPDashboard(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pq-icmp dashboard", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyPath := fs.String("key", "", "path to hybrid PQ private key (.key from 'cau pq-icmp keygen')")
	httpAddr := fs.String("http", "127.0.0.1:8443", "HTTP listen address (use 0.0.0.0:8443 for separate LAN/Internet server, or 127.0.0.1:8443 behind Cloudflare Tunnel)")
	listenAddr := fs.String("listen", "", "ICMP/UDP carrier listen address (default 0.0.0.0 for icmp, 0.0.0.0:9443 for udp)")
	transportKind := fs.String("transport", "icmp", "packet carrier: icmp, icmp6, udp, or none (HTTPS/Cloudflare Tunnel only)")
	tokenEnv := fs.String("token-env", "CAU_DASHBOARD_TOKEN", "environment variable holding optional ingest/fallback Bearer token")
	aclPath := fs.String("acl", "", "path to True Zero-Trust ACL JSON file (required for Double 8-Digit TOTP & serious commands)")
	statePath := fs.String("state", "", "optional persistent state JSON path (mode 0600) for registered agents, commands, policies, and enroll tokens")
	tlsCert := fs.String("tls-cert", "", "optional TLS certificate PEM path for native HTTPS directly on --http")
	tlsKey := fs.String("tls-key", "", "optional TLS private key PEM path for native HTTPS directly on --http")
	requireEnroll := fs.Bool("require-enroll-token", false, "require a valid Zero-Trust enrollment token for new agent registration")
	bootstrapEnrollEnv := fs.String("bootstrap-enroll-token-env", "", "env var holding initial agent enrollment token")
	verifySenderPath := fs.String("verify-sender", "", "optional hex Ed25519 public key file to verify alert sender signatures")
	auditLog := fs.String("audit-log", "", "optional append-only hash-chained zero-trust audit JSONL file (mode 0600)")
	totpSkew := fs.Int("totp-skew", 0, "allowed 30-second TOTP clock skew steps (0 = strict window per paper, 1 = ±30s)")
	cfHostname := fs.String("cf-tunnel-hostname", "", "Cloudflare Tunnel public hostname (enables Cloudflare Tunnel mode)")
	cfTunnelID := fs.String("cf-tunnel-id", "", "optional Cloudflare Tunnel UUID")
	cfProxies := fs.String("cf-trusted-proxies", "", "comma-separated trusted proxy CIDRs for CF-Connecting-IP (default 127.0.0.1/32,::1/128)")
	cfAud := fs.String("cf-access-aud", "", "optional Cloudflare Access Application AUD tag to enforce")
	cfTeamDomain := fs.String("cf-access-team-domain", "", "Cloudflare Access team domain (e.g. myteam.cloudflareaccess.com) for RS256 JWKS verification")
	cfRequireAccess := fs.Bool("cf-require-access", false, "require valid Cf-Access-Jwt-Assertion header in addition to CAU ACL + Double-TOTP")
	logPath := fs.String("log", "", "optional append-only JSONL file for decrypted alerts (mode 0600)")
	maxAlerts := fs.Int("max-alerts", 1000, "maximum in-memory alerts kept for the dashboard")
	relayTarget := fs.String("relay-target", "", "optional comma-separated upstream dashboard target(s) to relay alerts via multi-channel PQ-ICMP/HTTPS")
	relayPubPath := fs.String("relay-pubkey", "", "upstream dashboard hybrid PQ public key (.pub) for --relay-target")
	relayChannels := fs.Int("relay-channels", pqicmp.DefaultChannels, "parallel channels for upstream relay (default 4)")
	relayTransport := fs.String("relay-transport", "", "carrier for upstream relay (default: same as --transport)")
	cfIDEnv := fs.String("cf-access-id-env", "CF_ACCESS_CLIENT_ID", "env var holding Cloudflare Access Service Token ID for upstream relay")
	cfSecEnv := fs.String("cf-access-secret-env", "CF_ACCESS_CLIENT_SECRET", "env var holding Cloudflare Access Service Token Secret for upstream relay")
	if err := fs.Parse(interspersed(fs, args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return report.ExitOK
		}
		return report.ExitUsage
	}
	if *keyPath == "" {
		fmt.Fprintln(stderr, "[ERROR] --key is required (generate one with 'cau pq-icmp keygen')")
		return report.ExitUsage
	}
	priv, err := pqicmp.LoadPrivateKeyFile(*keyPath)
	if err != nil {
		fmt.Fprintf(stderr, "[ERROR] load private key: %v\n", err)
		return report.ExitRunFailed
	}

	var aclPol *pqicmp.ACLPolicy
	if strings.TrimSpace(*aclPath) != "" {
		aclPol, err = pqicmp.LoadACLFile(*aclPath)
		if err != nil {
			fmt.Fprintf(stderr, "[ERROR] load ACL: %v\n", err)
			return report.ExitRunFailed
		}
	}

	var tr pqicmp.PacketTransport
	lAddr := *listenAddr
	if !strings.EqualFold(*transportKind, "none") {
		if lAddr == "" && strings.EqualFold(*transportKind, "udp") {
			lAddr = "0.0.0.0:9443"
		}
		tr, err = openPQICMPTransport(*transportKind, lAddr, "", "", "")
		if err != nil {
			fmt.Fprintf(stderr, "[ERROR] %v\n", err)
			return report.ExitRunFailed
		}
		defer tr.Close()
	}

	var relaySender *pqicmp.MultiChannelSender
	if strings.TrimSpace(*relayTarget) != "" {
		if *relayPubPath == "" {
			fmt.Fprintln(stderr, "[ERROR] --relay-pubkey is required when --relay-target is set")
			return report.ExitUsage
		}
		rPub, err := pqicmp.LoadPublicKeyFile(*relayPubPath)
		if err != nil {
			fmt.Fprintf(stderr, "[ERROR] load relay public key: %v\n", err)
			return report.ExitRunFailed
		}
		rKind := *relayTransport
		if rKind == "" {
			rKind = *transportKind
			if strings.EqualFold(rKind, "none") {
				rKind = "https"
			}
		}
		rSock, err := openPQICMPTransport(rKind, "", os.Getenv(*tokenEnv), os.Getenv(*cfIDEnv), os.Getenv(*cfSecEnv))
		if err != nil {
			fmt.Fprintf(stderr, "[ERROR] open relay transport: %v\n", err)
			return report.ExitRunFailed
		}
		defer rSock.Close()
		relaySender, err = pqicmp.NewSender(pqicmp.SenderOptions{
			Targets:   splitTargets(*relayTarget),
			Recipient: rPub,
			Channels:  *relayChannels,
			Transport: rSock,
		})
		if err != nil {
			fmt.Fprintf(stderr, "[ERROR] init relay sender: %v\n", err)
			return report.ExitRunFailed
		}
	}

	var verifySender ed25519.PublicKey
	if strings.TrimSpace(*verifySenderPath) != "" {
		raw, rerr := safefs.ReadFile(*verifySenderPath, 4096)
		if rerr != nil {
			fmt.Fprintf(stderr, "[ERROR] read --verify-sender: %v\n", rerr)
			return report.ExitRunFailed
		}
		pubRaw, derr := hex.DecodeString(strings.TrimSpace(string(raw)))
		if derr != nil || len(pubRaw) != ed25519.PublicKeySize {
			fmt.Fprintf(stderr, "[ERROR] --verify-sender must contain a 64-hex Ed25519 public key\n")
			return report.ExitUsage
		}
		verifySender = ed25519.PublicKey(pubRaw)
	}
	bootstrapEnroll := ""
	if strings.TrimSpace(*bootstrapEnrollEnv) != "" {
		bootstrapEnroll = os.Getenv(strings.TrimSpace(*bootstrapEnrollEnv))
	}

	cfCfg := pqicmp.CloudflareConfig{
		Enabled:           strings.TrimSpace(*cfHostname) != "" || *cfRequireAccess || strings.TrimSpace(*cfProxies) != "",
		Hostname:          strings.TrimSpace(*cfHostname),
		TunnelID:          strings.TrimSpace(*cfTunnelID),
		ServiceURL:        "http://" + *httpAddr,
		TrustedProxyCIDRs: splitTargets(*cfProxies),
		AccessAudience:    strings.TrimSpace(*cfAud),
		AccessTeamDomain:  strings.TrimSpace(*cfTeamDomain),
		RequireCFAccess:   *cfRequireAccess,
	}

	dash, err := pqicmp.NewDashboard(pqicmp.DashboardOptions{
		PrivateKey:           priv,
		VerifySender:         verifySender,
		Transport:            tr,
		HTTPAddr:             *httpAddr,
		APIToken:             os.Getenv(*tokenEnv),
		ACL:                  aclPol,
		ACLPath:              strings.TrimSpace(*aclPath),
		StatePath:            strings.TrimSpace(*statePath),
		TLSCertPath:          strings.TrimSpace(*tlsCert),
		TLSKeyPath:           strings.TrimSpace(*tlsKey),
		RequireEnrollToken:   *requireEnroll,
		BootstrapEnrollToken: bootstrapEnroll,
		TOTPSkew:             *totpSkew,
		AuditLogPath:         *auditLog,
		Cloudflare:           cfCfg,
		LogPath:              *logPath,
		Relay:                relaySender,
		MaxAlerts:            *maxAlerts,
	})
	if err != nil {
		fmt.Fprintf(stderr, "[ERROR] init dashboard: %v\n", err)
		return report.ExitRunFailed
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM) // audit:ok top-level CLI daemon signal context
	defer stop()

	fmt.Fprintf(stdout, "[*] CAU Zero-Trust Post-Quantum Management Dashboard listening on http://%s\n", *httpAddr)
	fmt.Fprintf(stdout, "[*] Cipher: %s | QUIC-FEC: 4-packet stripe (3 data + 1 parity, 1-of-4 loss tolerant)\n", pqicmp.CipherSuite)
	fmt.Fprintf(stdout, "[*] Carrier: %s (%s)\n", *transportKind, lAddr)
	if aclPol != nil {
		fmt.Fprintf(stdout, "[*] Zero-Trust ACL: ENABLED (default-deny, Double 8-Digit TOTP Fail-Anywhere-Restart, mass quorum=%d)\n", aclPol.MassCommandQuorum)
	} else {
		fmt.Fprintln(stdout, "[*] Zero-Trust ACL: not loaded (serious commands disabled fail-closed; pass --acl to enable)")
	}
	if cfCfg.Enabled {
		fmt.Fprintf(stdout, "[*] Cloudflare Tunnel integration: ENABLED (hostname=%s, require_cf_access=%v)\n", cfCfg.Hostname, cfCfg.RequireCFAccess)
	}
	if relaySender != nil {
		fmt.Fprintf(stdout, "[*] Upstream PQ relay armed -> %s (%d channels)\n", *relayTarget, *relayChannels)
	}

	if err := dash.Run(ctx); err != nil {
		fmt.Fprintf(stderr, "[ERROR] dashboard: %v\n", err)
		return report.ExitRunFailed
	}
	return report.ExitOK
}

func cmdPQICMPAgent(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pq-icmp agent", flag.ContinueOnError)
	fs.SetOutput(stderr)
	baseURL := fs.String("url", "", "Management Dashboard HTTP/HTTPS URL (required)")
	stateDir := fs.String("state", "/var/lib/cau/pq-agent", "persistent agent state directory (mode 0700)")
	agentID := fs.String("agent-id", "", "optional persistent agent ID (default: generated from hostname)")
	group := fs.String("group", "default", "agent fleet group label")
	enrollTokenEnv := fs.String("enroll-token-env", "CAU_ENROLL_TOKEN", "env var holding Zero-Trust enrollment token")
	pollInterval := fs.Duration("poll-interval", 10*time.Second, "command polling interval")
	boardPubPath := fs.String("board-pubkey", "", "pinned Management Board Ed25519 signing public key file (base64 or hex) to verify poll responses")
	insecureTLS := fs.Bool("insecure", false, "skip TLS certificate verification (self-signed LAN testing only)")
	cfIDEnv := fs.String("cf-access-id-env", "CF_ACCESS_CLIENT_ID", "env var holding Cloudflare Access Service Token ID")
	cfSecEnv := fs.String("cf-access-secret-env", "CF_ACCESS_CLIENT_SECRET", "env var holding Cloudflare Access Service Token Secret")
	if err := fs.Parse(interspersed(fs, args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return report.ExitOK
		}
		return report.ExitUsage
	}
	if strings.TrimSpace(*baseURL) == "" {
		fmt.Fprintln(stderr, "[ERROR] --url is required")
		return report.ExitUsage
	}
	var boardSignPub ed25519.PublicKey
	if strings.TrimSpace(*boardPubPath) != "" {
		raw, rerr := safefs.ReadFile(strings.TrimSpace(*boardPubPath), 4096)
		if rerr != nil {
			fmt.Fprintf(stderr, "[ERROR] read --board-pubkey: %v\n", rerr)
			return report.ExitRunFailed
		}
		txt := strings.TrimSpace(string(raw))
		var keyBytes []byte
		if decoded, derr := base64.StdEncoding.DecodeString(txt); derr == nil && len(decoded) == ed25519.PublicKeySize {
			keyBytes = decoded
		} else if decoded, herr := hex.DecodeString(txt); herr == nil && len(decoded) == ed25519.PublicKeySize {
			keyBytes = decoded
		} else {
			fmt.Fprintln(stderr, "[ERROR] --board-pubkey must contain a 32-byte Ed25519 public key (base64 or hex)")
			return report.ExitRunFailed
		}
		boardSignPub = ed25519.PublicKey(keyBytes)
	} else if strings.HasPrefix(strings.ToLower(strings.TrimSpace(*baseURL)), "http://") || *insecureTLS {
		fmt.Fprintln(stderr, "[WARN] --board-pubkey not set on unverified transport; poll response server_sig_b64 will not be pinned")
	}
	daemon, err := pqicmp.NewAgentDaemon(pqicmp.AgentConfig{
		DashboardURL: strings.TrimSpace(*baseURL),
		StateDir:     strings.TrimSpace(*stateDir),
		AgentID:      strings.TrimSpace(*agentID),
		Group:        strings.TrimSpace(*group),
		Version:      version,
		EnrollToken:  os.Getenv(*enrollTokenEnv),
		CFAccessID:   os.Getenv(*cfIDEnv),
		CFAccessSec:  os.Getenv(*cfSecEnv),
		InsecureTLS:  *insecureTLS,
		PollInterval: *pollInterval,
		BoardSignPub: boardSignPub,
		Logf: func(format string, a ...any) {
			fmt.Fprintf(stdout, "[pq-agent] "+format+"\n", a...)
		},
	})
	if err != nil {
		fmt.Fprintf(stderr, "[ERROR] init agent: %v\n", err)
		return report.ExitRunFailed
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM) // audit:ok top-level CLI daemon signal context
	defer stop()
	fmt.Fprintf(stdout, "[*] CAU Zero-Trust PQ-ICMP Agent %s connecting to %s (group=%s, poll=%s)\n",
		daemon.AgentID(), *baseURL, *group, *pollInterval)
	if err := daemon.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintf(stderr, "[ERROR] agent: %v\n", err)
		return report.ExitRunFailed
	}
	return report.ExitOK
}

func cmdPQICMPSend(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pq-icmp send", flag.ContinueOnError)
	fs.SetOutput(stderr)
	target := fs.String("target", "", "comma-separated dashboard IP/host/URL target(s) (LAN IP, public IP, or Cloudflare Tunnel https:// URL)")
	pubPath := fs.String("pubkey", "", "recipient dashboard hybrid PQ public key (.pub)")
	channels := fs.Int("channels", pqicmp.DefaultChannels, "number of parallel channels (default 4, max 16)")
	transportKind := fs.String("transport", "icmp", "carrier: icmp, icmp6, udp, https (4-packet QUIC-FEC over HTTPS/Cloudflare Tunnel), or http (single envelope)")
	tokenEnv := fs.String("token-env", "CAU_DASHBOARD_TOKEN", "environment variable holding optional Bearer token for HTTP/HTTPS carriers")
	cfIDEnv := fs.String("cf-access-id-env", "CF_ACCESS_CLIENT_ID", "env var holding Cloudflare Access Service Token ID")
	cfSecEnv := fs.String("cf-access-secret-env", "CF_ACCESS_CLIENT_SECRET", "env var holding Cloudflare Access Service Token Secret")
	message := fs.String("message", "", "alert JSON or text message to send")
	filePath := fs.String("file", "", "read alert payload from this file instead of --message")
	if err := fs.Parse(interspersed(fs, args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return report.ExitOK
		}
		return report.ExitUsage
	}
	if strings.TrimSpace(*target) == "" || *pubPath == "" {
		fmt.Fprintln(stderr, "[ERROR] --target and --pubkey are required")
		return report.ExitUsage
	}
	var payload []byte
	switch {
	case *filePath != "":
		b, err := safefs.ReadFile(*filePath, 16<<20)
		if err != nil {
			fmt.Fprintf(stderr, "[ERROR] read %s: %v\n", *filePath, err)
			return report.ExitRunFailed
		}
		payload = b
	case *message != "":
		payload = []byte(*message)
	default:
		fmt.Fprintln(stderr, "[ERROR] provide --message or --file")
		return report.ExitUsage
	}

	pub, err := pqicmp.LoadPublicKeyFile(*pubPath)
	if err != nil {
		fmt.Fprintf(stderr, "[ERROR] load public key: %v\n", err)
		return report.ExitRunFailed
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second) // audit:ok bounded one-shot CLI send timeout
	defer cancel()

	tok := os.Getenv(*tokenEnv)
	cfID := os.Getenv(*cfIDEnv)
	cfSec := os.Getenv(*cfSecEnv)

	if strings.EqualFold(*transportKind, "http") {
		var obj any
		if json.Valid(payload) {
			obj = json.RawMessage(payload)
		} else {
			obj = map[string]string{"message": string(payload)}
		}
		if err := pqicmp.SendEncryptedAlertHTTPCF(ctx, strings.TrimSpace(*target), tok, cfID, cfSec, pub, nil, obj, nil); err != nil {
			fmt.Fprintf(stderr, "[ERROR] %v\n", err)
			return report.ExitRunFailed
		}
		fmt.Fprintf(stdout, "Sent quantum-encrypted alert to %s via PQ-HTTP (%s)\n", *target, pqicmp.CipherSuite)
		return report.ExitOK
	}

	tr, err := openPQICMPTransport(*transportKind, "", tok, cfID, cfSec)
	if err != nil {
		fmt.Fprintf(stderr, "[ERROR] %v\n", err)
		return report.ExitRunFailed
	}
	defer tr.Close()

	sender, err := pqicmp.NewSender(pqicmp.SenderOptions{
		Targets:   splitTargets(*target),
		Recipient: pub,
		Channels:  *channels,
		Transport: tr,
	})
	if err != nil {
		fmt.Fprintf(stderr, "[ERROR] %v\n", err)
		return report.ExitRunFailed
	}
	shards, err := sender.SendPayload(ctx, payload)
	if err != nil {
		fmt.Fprintf(stderr, "[ERROR] send failed: %v\n", err)
		return report.ExitRunFailed
	}
	fmt.Fprintf(stdout, "Sent %d QUIC-FEC shards across %d %s channel(s) to %s (%s)\n",
		shards, *channels, *transportKind, *target, pqicmp.CipherSuite)
	return report.ExitOK
}

func cmdPQICMPFetch(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pq-icmp fetch", flag.ContinueOnError)
	fs.SetOutput(stderr)
	baseURL := fs.String("url", "http://127.0.0.1:8443", "Management Dashboard HTTP/HTTPS URL (LAN, Internet, or Cloudflare Tunnel)")
	limit := fs.Int("limit", 50, "maximum alerts to fetch")
	user := fs.String("user", "", "Zero-Trust ACL username (for Double 8-Digit TOTP read session)")
	totp1 := fs.String("totp1", "", "8-digit TOTP Layer 1 code")
	totp2 := fs.String("totp2", "", "8-digit TOTP Layer 2 code")
	tokenEnv := fs.String("token-env", "CAU_DASHBOARD_TOKEN", "environment variable holding optional API Bearer token")
	cfIDEnv := fs.String("cf-access-id-env", "CF_ACCESS_CLIENT_ID", "env var holding Cloudflare Access Service Token ID")
	cfSecEnv := fs.String("cf-access-secret-env", "CF_ACCESS_CLIENT_SECRET", "env var holding Cloudflare Access Service Token Secret")
	if err := fs.Parse(interspersed(fs, args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return report.ExitOK
		}
		return report.ExitUsage
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second) // audit:ok bounded one-shot CLI fetch timeout
	defer cancel()

	cfID := os.Getenv(*cfIDEnv)
	cfSec := os.Getenv(*cfSecEnv)
	tok := os.Getenv(*tokenEnv)
	if strings.TrimSpace(*user) != "" {
		var err error
		tok, err = pqicmp.OpenZeroTrustReadSession(ctx, *baseURL, *user, *totp1, *totp2, cfID, cfSec, nil)
		if err != nil {
			fmt.Fprintf(stderr, "[ERROR] zero-trust read auth: %v\n", err)
			return report.ExitRunFailed
		}
	}

	alerts, err := pqicmp.FetchEncryptedAlertsCF(ctx, *baseURL, tok, cfID, cfSec, *limit, nil)
	if err != nil {
		fmt.Fprintf(stderr, "[ERROR] %v\n", err)
		return report.ExitRunFailed
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(alerts); err != nil {
		fmt.Fprintf(stderr, "[ERROR] encode output: %v\n", err)
		return report.ExitRunFailed
	}
	return report.ExitOK
}

func cmdPQICMPCommand(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pq-icmp command", flag.ContinueOnError)
	fs.SetOutput(stderr)
	baseURL := fs.String("url", "http://127.0.0.1:8443", "Management Dashboard HTTP/HTTPS URL (LAN, Internet, or Cloudflare Tunnel)")
	user := fs.String("user", "", "Zero-Trust ACL operator username")
	totp1 := fs.String("totp1", "", "fresh 8-digit TOTP Layer 1 code (Device A)")
	totp2 := fs.String("totp2", "", "fresh 8-digit TOTP Layer 2 code (Device B)")
	action := fs.String("action", "", "serious action: mass_quarantine, mass_allow, quarantine, allow, isolate, or kill")
	targets := fs.String("targets", "", "comma-separated target agent IDs or group patterns (e.g. 'workstations/*' or '*')")
	artifact := fs.String("artifact", "", "file path, SHA-256 hash, or rule name")
	reason := fs.String("reason", "", "audit justification / incident ticket")
	approveID := fs.String("approve", "", "second-admin dual-control approval for an existing pending command ID")
	cfIDEnv := fs.String("cf-access-id-env", "CF_ACCESS_CLIENT_ID", "env var holding Cloudflare Access Service Token ID")
	cfSecEnv := fs.String("cf-access-secret-env", "CF_ACCESS_CLIENT_SECRET", "env var holding Cloudflare Access Service Token Secret")
	if err := fs.Parse(interspersed(fs, args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return report.ExitOK
		}
		return report.ExitUsage
	}
	if strings.TrimSpace(*user) == "" || strings.TrimSpace(*totp1) == "" || strings.TrimSpace(*totp2) == "" {
		fmt.Fprintln(stderr, "[ERROR] --user, --totp1, and --totp2 are required (True Zero-Trust Double 8-Digit TOTP)")
		return report.ExitUsage
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second) // audit:ok bounded one-shot CLI command timeout
	defer cancel()

	cfID := os.Getenv(*cfIDEnv)
	cfSec := os.Getenv(*cfSecEnv)

	var (
		cmd *pqicmp.SeriousCommand
		err error
	)
	if strings.TrimSpace(*approveID) != "" {
		cmd, err = pqicmp.ApproveSeriousCommand(ctx, *baseURL, *user, *totp1, *totp2, strings.TrimSpace(*approveID), cfID, cfSec, nil)
	} else {
		cmd, err = pqicmp.ExecuteSeriousCommand(ctx, *baseURL, *user, *totp1, *totp2, *action, splitTargets(*targets), *artifact, *reason, cfID, cfSec, nil)
	}
	if err != nil {
		fmt.Fprintf(stderr, "[ERROR] %v\n", err)
		return report.ExitRunFailed
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(cmd)
	return report.ExitOK
}

func cmdPQICMPTunnel(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "config" {
		fmt.Fprintln(stderr, "Usage: cau pq-icmp tunnel config --hostname <fqdn> [--tunnel-id <uuid>] [--service http://127.0.0.1:8443] [--systemd]")
		return report.ExitUsage
	}
	return cmdPQICMPTunnelConfig(args[1:], stdout, stderr)
}

func cmdPQICMPTunnelConfig(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pq-icmp tunnel config", flag.ContinueOnError)
	fs.SetOutput(stderr)
	hostname := fs.String("hostname", "cau-dashboard.example.com", "public Cloudflare Tunnel hostname")
	tunnelID := fs.String("tunnel-id", "", "named Cloudflare Tunnel UUID")
	serviceURL := fs.String("service", "http://127.0.0.1:8443", "local CAU Management Dashboard origin URL")
	credFile := fs.String("credentials-file", "", "path to cloudflared tunnel credentials JSON")
	systemd := fs.Bool("systemd", false, "also print a hardened systemd service unit")
	if err := fs.Parse(interspersed(fs, args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return report.ExitOK
		}
		return report.ExitUsage
	}
	fmt.Fprint(stdout, pqicmp.GenerateCloudflaredConfig(*hostname, *tunnelID, *serviceURL, *credFile))
	if *systemd {
		fmt.Fprintln(stdout, "\n# ── systemd unit (/etc/systemd/system/cloudflared-cau.service) ──")
		fmt.Fprint(stdout, pqicmp.GenerateCloudflaredSystemd("/etc/cloudflared/cau-dashboard.yml"))
	}
	return report.ExitOK
}

func cmdPQICMPDeploy(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pq-icmp deploy", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "./cau-dashboard-deploy", "target state directory (created mode 0700)")
	mode := fs.String("mode", string(pqicmp.DeployModeCloudflare), "deployment exposure profile: cloudflare, lan, or internet")
	hostname := fs.String("hostname", "", "dashboard FQDN (cloudflare) or LAN/public IP (lan/internet)")
	tunnelID := fs.String("tunnel-id", "", "named Cloudflare Tunnel UUID (for --mode cloudflare)")
	httpAddr := fs.String("http", "", "dashboard HTTP bind address (default 127.0.0.1:8443 for cloudflare, 0.0.0.0:8443 for lan/internet)")
	transport := fs.String("transport", "", "packet carrier: none, icmp, icmp6, or udp (defaults by --mode)")
	listenAddr := fs.String("listen", "", "ICMP/UDP carrier bind address")
	binPath := fs.String("bin", "/usr/local/bin/cau", "installed cau binary path written into systemd unit")
	svcUser := fs.String("service-user", "cau-dash", "dedicated OS user written into systemd unit")
	admin1 := fs.String("admin", "admin", "primary Zero-Trust admin username")
	admin2 := fs.String("admin2", "", "second distinct Zero-Trust admin username (required when --quorum 2)")
	quorum := fs.Int("quorum", 1, "dual-control quorum for mass_quarantine/mass_allow (1 or 2)")
	cidrs := fs.String("cidrs", "", "optional comma-separated allowed source IP CIDRs for enrolled admins")
	cfAud := fs.String("cf-access-aud", "", "optional Cloudflare Access Application AUD tag")
	cfRequire := fs.Bool("cf-require-access", false, "enforce Cf-Access-Jwt-Assertion in addition to CAU Double-TOTP")
	force := fs.Bool("force", false, "overwrite existing keys/ACL in --dir (dangerous)")
	asJSON := fs.Bool("json", false, "print deployment summary as JSON")
	if err := fs.Parse(interspersed(fs, args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return report.ExitOK
		}
		return report.ExitUsage
	}

	admins := []string{*admin1}
	if strings.TrimSpace(*admin2) != "" {
		admins = append(admins, *admin2)
	}
	res, err := pqicmp.DeployFirstTime(pqicmp.DeployOptions{
		Dir:             *dir,
		Mode:            pqicmp.DeployMode(strings.ToLower(strings.TrimSpace(*mode))),
		Hostname:        *hostname,
		TunnelID:        *tunnelID,
		HTTPAddr:        *httpAddr,
		Transport:       *transport,
		ListenAddr:      *listenAddr,
		BinaryPath:      *binPath,
		ServiceUser:     *svcUser,
		Admins:          admins,
		Quorum:          *quorum,
		AllowedCIDRs:    splitTargets(*cidrs),
		CFAccessAud:     *cfAud,
		RequireCFAccess: *cfRequire,
		Force:           *force,
	})
	if err != nil {
		fmt.Fprintf(stderr, "[ERROR] %v\n", err)
		return report.ExitRunFailed
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		return report.ExitOK
	}

	fmt.Fprintf(stdout, "CAU Zero-Trust Post-Quantum Dashboard — First-Time Deployment Ready\n")
	fmt.Fprintf(stdout, "  Mode:             %s\n", res.Mode)
	fmt.Fprintf(stdout, "  Cipher Suite:     %s\n", res.CipherSuite)
	fmt.Fprintf(stdout, "  State Dir:        %s (0700)\n", res.StateDir)
	fmt.Fprintf(stdout, "  Public Key:       %s (SHA-256: %s)\n", res.PublicKeyPath, res.PublicKeySHA256[:16]+"...")
	fmt.Fprintf(stdout, "  Private Key:      %s (0600 — never share)\n", res.PrivateKeyPath)
	fmt.Fprintf(stdout, "  Zero-Trust ACL:   %s (0600, admins=%v, mass-quorum=%d)\n", res.ACLPath, res.Admins, res.Quorum)
	fmt.Fprintf(stdout, "  TOTP Enrollment:  %s (0600 — scan onto TWO separate devices, then shred!)\n", res.EnrollmentPath)
	fmt.Fprintf(stdout, "  Systemd Unit:     %s\n", res.SystemdUnitPath)
	if res.CloudflareYMLPath != "" {
		fmt.Fprintf(stdout, "  Cloudflare YML:   %s\n", res.CloudflareYMLPath)
		fmt.Fprintf(stdout, "  Cloudflare Unit:  %s\n", res.CloudflareUnit)
	}
	fmt.Fprintf(stdout, "  Agent Bundle:     %s (copy to remote Linux/Windows/macOS/Android agents)\n", res.AgentBundleDir)
	return report.ExitOK
}
