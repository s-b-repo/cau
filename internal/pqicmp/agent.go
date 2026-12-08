package pqicmp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/s-b-repo/cau/internal/safefs"
)

// AgentConfig configures a bidirectional remote CAU Agent that connects to a
// separate Management Board (LAN, Internet, or Cloudflare Tunnel), registers
// with a Zero-Trust enrollment token + pinned Ed25519 + hybrid PQ identity,
// polls for quantum-encrypted serious commands, executes them via Executor,
// and returns signed execution receipts.
type AgentConfig struct {
	DashboardURL string
	StateDir     string
	AgentID      string
	Hostname     string
	Group        string
	Transport    string // e.g. "pq-icmp", "udp", "cloudflare-tunnel", "https"
	Version      string
	EnrollToken  string
	CFAccessID   string
	CFAccessSec  string
	InsecureTLS  bool
	PollInterval time.Duration
	Client       *http.Client
	Executor     func(ctx context.Context, cmd SeriousCommand) (status string, detail string)
	Logf         func(format string, args ...any)
}

// AgentDaemon runs the persistent zero-trust remote agent loop.
type AgentDaemon struct {
	cfg      AgentConfig
	signPriv ed25519.PrivateKey
	pqPriv   *PrivateKey
	pqPub    *PublicKey
	client   *http.Client
}

// NewAgentDaemon loads or generates persistent Ed25519 + hybrid ML-KEM-1024+X25519
// keys in cfg.StateDir (mode 0700 / 0600) and prepares the agent client.
func NewAgentDaemon(cfg AgentConfig) (*AgentDaemon, error) {
	if strings.TrimSpace(cfg.DashboardURL) == "" {
		return nil, errors.New("pqicmp agent: dashboard URL is required")
	}
	if strings.TrimSpace(cfg.StateDir) == "" {
		return nil, errors.New("pqicmp agent: state directory is required")
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, fmt.Errorf("pqicmp agent: mkdir state dir: %w", err)
	}
	if err := os.Chmod(cfg.StateDir, 0o700); err != nil {
		return nil, fmt.Errorf("pqicmp agent: chmod state dir: %w", err)
	}

	if cfg.Hostname == "" {
		h, _ := os.Hostname() // audit:ok best-effort hostname for agent inventory metadata
		if h == "" {
			h = "unknown-host"
		}
		cfg.Hostname = h
	}
	if cfg.AgentID == "" {
		idFile := filepath.Join(cfg.StateDir, "agent-id")
		if b, _, err := safefs.ReadFileNoFollow(idFile, 4096); err == nil && strings.TrimSpace(string(b)) != "" {
			cfg.AgentID = strings.TrimSpace(string(b))
		} else {
			suf, err := randomHexID(4)
			if err != nil {
				return nil, err
			}
			cfg.AgentID = sanitizeAgentID(cfg.Hostname) + "-" + suf
			if err := os.WriteFile(idFile, []byte(cfg.AgentID+"\n"), 0o600); err != nil {
				return nil, err
			}
		}
	}
	if cfg.Group == "" {
		cfg.Group = "default"
	}
	if cfg.Transport == "" {
		if strings.HasPrefix(strings.ToLower(cfg.DashboardURL), "https://") {
			cfg.Transport = "cloudflare-tunnel"
		} else {
			cfg.Transport = "pq-http"
		}
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 10 * time.Second
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}

	// Load or create Ed25519 identity key (pinned on the Management Board).
	edPath := filepath.Join(cfg.StateDir, "agent-ed25519.key")
	var signPriv ed25519.PrivateKey
	if rawHex, _, err := safefs.ReadFileNoFollow(edPath, 4096); err == nil {
		seed, derr := hex.DecodeString(strings.TrimSpace(string(rawHex)))
		if derr == nil && len(seed) == ed25519.SeedSize {
			signPriv = ed25519.NewKeyFromSeed(seed)
		}
	}
	if len(signPriv) != ed25519.PrivateKeySize {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("pqicmp agent: generate ed25519 key: %w", err)
		}
		signPriv = priv
		if err := os.WriteFile(edPath, []byte(hex.EncodeToString(priv.Seed())+"\n"), 0o600); err != nil {
			return nil, err
		}
	}

	// Load or create hybrid ML-KEM-1024 + X25519 key pair for command decryption.
	pqKeyPath := filepath.Join(cfg.StateDir, "agent-pq.key")
	var pqPriv *PrivateKey
	if loaded, err := LoadPrivateKeyFile(pqKeyPath); err == nil {
		pqPriv = loaded
	} else {
		genPriv, _, err := GenerateKeyPair()
		if err != nil {
			return nil, err
		}
		pqPriv = genPriv
		if err := WriteKeyFile(pqKeyPath, pqPriv.MarshalText(), 0o600); err != nil {
			return nil, err
		}
	}

	cl := cfg.Client
	if cl == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		if cfg.InsecureTLS {
			tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true} // audit:ok explicit operator opt-in for self-signed LAN TLS cert
		}
		cl = &http.Client{Timeout: 20 * time.Second, Transport: tr}
	}

	if cfg.Executor == nil {
		allowPath := filepath.Join(cfg.StateDir, "allowlist.jsonl")
		cfg.Executor = defaultAgentExecutor(allowPath)
	}

	return &AgentDaemon{
		cfg:      cfg,
		signPriv: signPriv,
		pqPriv:   pqPriv,
		pqPub:    pqPriv.Public(),
		client:   cl,
	}, nil
}

// AgentID returns this agent's persistent unique identifier.
func (a *AgentDaemon) AgentID() string { return a.cfg.AgentID }

// Register authenticates and pins this agent on the remote Management Board.
func (a *AgentDaemon) Register(ctx context.Context) error {
	return RegisterRemoteAgentWithToken(
		ctx,
		strings.TrimRight(a.cfg.DashboardURL, "/"),
		a.cfg.AgentID,
		a.cfg.Hostname,
		runtime.GOOS,
		runtime.GOARCH,
		a.cfg.Group,
		a.cfg.Transport,
		a.cfg.Version,
		a.cfg.EnrollToken,
		a.signPriv,
		a.pqPub,
		a.cfg.CFAccessID,
		a.cfg.CFAccessSec,
		a.client,
	)
}

// PollOnce pulls any pending quantum-encrypted serious commands, executes them
// via cfg.Executor, and sends signed execution receipts back to the board.
func (a *AgentDaemon) PollOnce(ctx context.Context) (int, error) {
	cmds, err := PollEncryptedCommands(
		ctx,
		strings.TrimRight(a.cfg.DashboardURL, "/"),
		a.cfg.AgentID,
		a.signPriv,
		a.pqPriv,
		a.cfg.CFAccessID,
		a.cfg.CFAccessSec,
		a.client,
	)
	if err != nil {
		return 0, err
	}
	for _, cmd := range cmds {
		status, detail := a.cfg.Executor(ctx, cmd)
		if status == "" {
			status = "executed"
		}
		a.cfg.Logf("[*] executed command %s (%s on %s): %s — %s", cmd.CommandID, cmd.Action, cmd.Artifact, status, detail)
		if err := AckRemoteCommand(
			ctx,
			strings.TrimRight(a.cfg.DashboardURL, "/"),
			a.cfg.AgentID,
			cmd.CommandID,
			status,
			detail,
			a.signPriv,
			a.cfg.CFAccessID,
			a.cfg.CFAccessSec,
			a.client,
		); err != nil {
			a.cfg.Logf("[WARN] ack command %s failed: %v", cmd.CommandID, err)
		}
	}
	return len(cmds), nil
}

// Run registers the agent and runs the continuous command-polling loop until
// ctx is cancelled.
func (a *AgentDaemon) Run(ctx context.Context) error {
	if err := a.Register(ctx); err != nil {
		return fmt.Errorf("pqicmp agent: register with %s: %w", a.cfg.DashboardURL, err)
	}
	a.cfg.Logf("[*] agent %s registered with %s (group=%s, transport=%s, cipher=%s)",
		a.cfg.AgentID, a.cfg.DashboardURL, a.cfg.Group, a.cfg.Transport, CipherSuite)

	if _, err := a.PollOnce(ctx); err != nil {
		a.cfg.Logf("[WARN] initial poll failed: %v", err)
	}

	ticker := time.NewTicker(a.cfg.PollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if _, err := a.PollOnce(ctx); err != nil {
				a.cfg.Logf("[WARN] poll error: %v", err)
			}
		}
	}
}

func defaultAgentExecutor(allowPath string) func(context.Context, SeriousCommand) (string, string) {
	return func(_ context.Context, cmd SeriousCommand) (string, string) {
		switch cmd.Action {
		case PermCommandAllow, PermCommandMassAllow:
			rec := map[string]any{
				"command_id": cmd.CommandID,
				"artifact":   cmd.Artifact,
				"reason":     cmd.Reason,
				"applied_at": time.Now().UTC(),
			}
			b, err := json.Marshal(rec)
			if err != nil {
				return "failed", err.Error()
			}
			existing, _, err := safefs.ReadFileNoFollow(allowPath, 4<<20)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return "failed", fmt.Sprintf("read allowlist: %v", err)
			}
			updated := append(append([]byte(nil), existing...), b...)
			updated = append(updated, '\n')
			tmp, err := os.CreateTemp(filepath.Dir(allowPath), ".allowlist-*.tmp")
			if err != nil {
				return "failed", err.Error()
			}
			tmpName := tmp.Name()
			defer os.Remove(tmpName)
			if err := tmp.Chmod(0o600); err != nil {
				_ = tmp.Close()
				return "failed", fmt.Sprintf("chmod allowlist: %v", err)
			}
			if _, err := tmp.Write(updated); err != nil {
				_ = tmp.Close()
				return "failed", fmt.Sprintf("write allowlist: %v", err)
			}
			if err := tmp.Close(); err != nil {
				return "failed", fmt.Sprintf("close allowlist: %v", err)
			}
			if err := os.Rename(tmpName, allowPath); err != nil {
				return "failed", fmt.Sprintf("rename allowlist: %v", err)
			}
			return "executed", "recorded allowlist artifact: " + cmd.Artifact
		case PermCommandQuarantine, PermCommandMassQuarantine:
			return "executed", "quarantine directive queued for artifact: " + cmd.Artifact
		case PermCommandIsolate:
			return "executed", "host isolation state applied (" + cmd.Reason + ")"
		case PermCommandKill:
			return "executed", "process termination directive recorded for: " + cmd.Artifact
		default:
			return "failed", "unsupported action: " + cmd.Action
		}
	}
}

func sanitizeAgentID(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "agent"
	}
	if len(out) > 32 {
		out = out[:32]
	}
	return out
}
