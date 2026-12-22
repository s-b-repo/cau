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
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/s-b-repo/cau/internal/netblock"
	"github.com/s-b-repo/cau/internal/procscan"
	"github.com/s-b-repo/cau/internal/quarantine"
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
	BoardSignPub ed25519.PublicKey
	// Ops is the host-effecting surface serious commands reach (quarantine,
	// isolate, kill). Nil means the real operator below, rooted in StateDir;
	// tests inject a fake. A command whose payload carries no usable target
	// is reported "failed", never "executed".
	Ops  AgentOps
	Logf func(format string, args ...any)
}

// AgentOps performs the host actions a serious command asks for. Each
// method returns a detail string for the receipt, or an error — an error is
// reported to the dashboard as a failed command, so an operator that cannot
// act must say so rather than let the executor claim success.
type AgentOps interface {
	Quarantine(ctx context.Context, cmd SeriousCommand) (string, error)
	Isolate(ctx context.Context, cmd SeriousCommand) (string, error)
	Kill(ctx context.Context, pid int, startTicks uint64, comm string, cmd SeriousCommand) (string, error)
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
			if err := safefs.WriteFileAtomic(idFile, []byte(cfg.AgentID+"\n"), 0o600); err != nil {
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
		if err := safefs.WriteFileAtomic(edPath, []byte(hex.EncodeToString(priv.Seed())+"\n"), 0o600); err != nil {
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
		ops := cfg.Ops
		if ops == nil {
			ops = newRealAgentOps(cfg.StateDir)
		}
		cfg.Executor = agentExecutor(allowPath, ops)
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
	cmds, err := PollEncryptedCommandsVerified(
		ctx,
		strings.TrimRight(a.cfg.DashboardURL, "/"),
		a.cfg.AgentID,
		a.signPriv,
		a.pqPriv,
		a.cfg.BoardSignPub,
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
			// An executor that reports nothing has not evidenced execution:
			// the receipt says failed, never a guessed success.
			status = "failed"
			if detail == "" {
				detail = "executor returned no status"
			}
		}
		a.cfg.Logf("[*] command %s (%s on %s): %s — %s", cmd.CommandID, cmd.Action, cmd.Artifact, status, detail)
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
	return agentExecutor(allowPath, nil)
}

// agentExecutor is the default serious-command executor. Allow records to
// the local allowlist file (as before); quarantine, isolate and kill are
// routed through ops and are only ever reported "executed" when the
// operator actually did the thing. A payload with no usable target — an
// empty artifact, an unparseable pid, or an operator error — is "failed"
// with the reason, never a queued-directive fiction.
func agentExecutor(allowPath string, ops AgentOps) func(context.Context, SeriousCommand) (string, string) {
	return func(ctx context.Context, cmd SeriousCommand) (string, string) {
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
			if strings.TrimSpace(cmd.Artifact) == "" {
				return "failed", "quarantine command carries no usable target file"
			}
			if ops == nil {
				return "failed", "no quarantine operator configured on this agent"
			}
			detail, err := ops.Quarantine(ctx, cmd)
			if err != nil {
				return "failed", err.Error()
			}
			if detail == "" {
				detail = "quarantined " + cmd.Artifact
			}
			return "executed", detail
		case PermCommandIsolate:
			if strings.TrimSpace(cmd.Artifact) == "" {
				return "failed", "isolate command carries no usable peer target"
			}
			if ops == nil {
				return "failed", "no isolation operator configured on this agent"
			}
			detail, err := ops.Isolate(ctx, cmd)
			if err != nil {
				return "failed", err.Error()
			}
			if detail == "" {
				detail = "isolated peer " + cmd.Artifact
			}
			return "executed", detail
		case PermCommandKill:
			pid, startTicks, comm, perr := parseKillTarget(cmd.Artifact)
			if perr != nil {
				return "failed", perr.Error()
			}
			if ops == nil {
				return "failed", "no process operator configured on this agent"
			}
			detail, err := ops.Kill(ctx, pid, startTicks, comm, cmd)
			if err != nil {
				return "failed", err.Error()
			}
			if detail == "" {
				detail = fmt.Sprintf("killed pid %d", pid)
			}
			return "executed", detail
		default:
			return "failed", "unsupported action: " + cmd.Action
		}
	}
}

// parseKillTarget reads a kill command's artifact as a process identity.
// Accepted spellings: "1234", "pid:1234", "pid:1234:start:9876",
// "pid:1234:start:9876:comm:bash", and the key=value form
// "pid=1234,startticks=9876,comm=bash". Start/comm are optional identity
// expectations: when present, the operator must prove the live process is
// still that process before signalling it.
func parseKillTarget(artifact string) (pid int, startTicks uint64, comm string, err error) {
	s := strings.TrimSpace(artifact)
	if s == "" {
		return 0, 0, "", errors.New("kill command carries no usable target pid")
	}
	setStart := func(v string) error {
		n, perr := strconv.ParseUint(strings.TrimSpace(v), 10, 64)
		if perr != nil {
			return fmt.Errorf("kill target start ticks %q is not a number", v)
		}
		startTicks = n
		return nil
	}
	if strings.Contains(s, "=") {
		for _, part := range strings.Split(s, ",") {
			k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
			if !ok {
				return 0, 0, "", fmt.Errorf("kill target %q is not pid[=..][,startticks=..][,comm=..]", artifact)
			}
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "pid":
				n, perr := strconv.Atoi(strings.TrimSpace(v))
				if perr != nil {
					return 0, 0, "", fmt.Errorf("kill target pid %q is not a number", v)
				}
				pid = n
			case "startticks", "start":
				if err := setStart(v); err != nil {
					return 0, 0, "", err
				}
			case "comm":
				comm = strings.TrimSpace(v)
			default:
				return 0, 0, "", fmt.Errorf("kill target key %q is not understood", k)
			}
		}
	} else if strings.Contains(s, ":") {
		parts := strings.Split(s, ":")
		i := 0
		if strings.EqualFold(parts[0], "pid") {
			if len(parts) < 2 {
				return 0, 0, "", fmt.Errorf("kill target %q carries no pid", artifact)
			}
			i = 1
		}
		n, perr := strconv.Atoi(strings.TrimSpace(parts[i]))
		if perr != nil {
			return 0, 0, "", fmt.Errorf("kill target pid %q is not a number", parts[i])
		}
		pid = n
		i++
		for i < len(parts) {
			switch strings.ToLower(strings.TrimSpace(parts[i])) {
			case "start", "startticks":
				if i+1 >= len(parts) {
					return 0, 0, "", fmt.Errorf("kill target %q: start without a value", artifact)
				}
				if err := setStart(parts[i+1]); err != nil {
					return 0, 0, "", err
				}
				i += 2
			case "comm":
				comm = strings.Join(parts[i+1:], ":")
				i = len(parts)
			default:
				return 0, 0, "", fmt.Errorf("kill target field %q is not understood", parts[i])
			}
		}
	} else {
		n, perr := strconv.Atoi(s)
		if perr != nil {
			return 0, 0, "", fmt.Errorf("kill target pid %q is not a number", s)
		}
		pid = n
	}
	if pid <= 1 {
		return 0, 0, "", fmt.Errorf("kill target pid %d is protected (PID 1 and the agent itself are never signalled)", pid)
	}
	return pid, startTicks, comm, nil
}

// verifyKillIdentity checks a live process against the identity a kill
// command expected. A mismatch (recycled PID, exec in place) is a refusal,
// not a best-effort signal.
func verifyKillIdentity(pid int, startTicks uint64, comm string, live procscan.Process) error {
	if startTicks != 0 && live.StartTicks != startTicks {
		return fmt.Errorf("kill refused: pid %d start ticks %d do not match the command's %d (process changed since the command was issued)", pid, live.StartTicks, startTicks)
	}
	if comm != "" && live.Comm != comm {
		return fmt.Errorf("kill refused: pid %d comm %q does not match the command's %q (process changed since the command was issued)", pid, live.Comm, comm)
	}
	return nil
}

// realAgentOps is the production AgentOps: the quarantine vault under the
// agent state dir, netblock for isolation (with the host's protected set
// recomputed at block time), and procscan's identity-checked Respond for
// kills.
type realAgentOps struct {
	quarantineDir string
	ledger        string
	procRoot      string
}

func newRealAgentOps(stateDir string) *realAgentOps {
	return &realAgentOps{
		quarantineDir: filepath.Join(stateDir, "quarantine"),
		ledger:        filepath.Join(stateDir, "netblock.log"),
		procRoot:      "/proc",
	}
}

func (r *realAgentOps) Quarantine(_ context.Context, cmd SeriousCommand) (string, error) {
	path := strings.TrimSpace(cmd.Artifact)
	if path == "" {
		return "", errors.New("quarantine command carries no usable target file")
	}
	store, err := quarantine.Open(r.quarantineDir)
	if err != nil {
		return "", fmt.Errorf("quarantine %s: %w", path, err)
	}
	entry, err := store.Quarantine(path, "pqicmp command "+cmd.CommandID+": "+cmd.Reason, false)
	if err != nil {
		return "", fmt.Errorf("quarantine %s: %w", path, err)
	}
	return fmt.Sprintf("quarantined %s into the vault (id %s, %d bytes, sha256 %s)", entry.OriginalPath, entry.ID, entry.Size, entry.SHA256), nil
}

func (r *realAgentOps) Isolate(_ context.Context, cmd SeriousCommand) (string, error) {
	artifact := strings.TrimSpace(cmd.Artifact)
	blocker, err := netblock.Open(netblock.Options{
		Protect:  netblock.LocalProtect(r.procRoot, "/etc"),
		ProcRoot: r.procRoot,
		Ledger:   r.ledger,
	})
	if err != nil {
		return "", fmt.Errorf("isolate %s: %w", artifact, err)
	}
	defer func() { _ = blocker.Close() }()

	low := strings.ToLower(artifact)
	if low == "unisolate" {
		if err := blocker.Unisolate(); err != nil {
			return "", fmt.Errorf("unisolate host: %w", err)
		}
		return "host isolation lifted", nil
	}
	if low == "host" || strings.HasPrefix(low, "host:") {
		var allow []string
		if strings.HasPrefix(low, "host:") {
			for _, part := range strings.Split(artifact[5:], ",") {
				if p := strings.TrimSpace(part); p != "" {
					allow = append(allow, p)
				}
			}
		}
		if len(allow) == 0 {
			return "", errors.New("refusing host isolation with an empty allowlist (use host:<ip|cidr,...> to prevent lockout)")
		}
		what, err := blocker.Isolate(allow, "pqicmp isolate "+cmd.CommandID+": "+cmd.Reason)
		if err != nil {
			return "", fmt.Errorf("isolate host: %w", err)
		}
		return what, nil
	}
	if net.ParseIP(artifact) == nil {
		if _, _, cidrErr := net.ParseCIDR(artifact); cidrErr != nil {
			return "", fmt.Errorf("isolate target %q is not a peer IP, CIDR, \"host[:allowlist]\", or \"unisolate\"", artifact)
		}
	}
	what, err := blocker.Block(artifact, "pqicmp isolate "+cmd.CommandID+": "+cmd.Reason)
	if err != nil {
		return "", fmt.Errorf("isolate %s: %w", artifact, err)
	}
	return "isolated " + artifact + ": " + what, nil
}

func (r *realAgentOps) Kill(_ context.Context, pid int, startTicks uint64, comm string, cmd SeriousCommand) (string, error) {
	if pid <= 1 || pid == os.Getpid() {
		return "", fmt.Errorf("kill refused: pid %d is protected (PID 1 and this agent are never signalled)", pid)
	}
	live, ok := procscan.Lookup(r.procRoot, pid)
	if !ok {
		return "", fmt.Errorf("kill pid %d: process not found or not readable", pid)
	}
	if err := verifyKillIdentity(pid, startTicks, comm, live); err != nil {
		return "", err
	}
	// The dashboard command, already TOTP- and digest-bound upstream, is the
	// confirmation Respond asks for; Respond itself re-reads identity and
	// ancestry and signals only on an exact match.
	live.Score = procscan.DefaultRespondScore
	resps := procscan.Respond(&procscan.Result{Flagged: []procscan.Process{live}},
		procscan.RespondOptions{Action: procscan.ActionKill, MinScore: procscan.DefaultRespondScore, ProcRoot: r.procRoot})
	if len(resps) != 1 || !resps[0].Applied {
		reason := "no response"
		if len(resps) == 1 {
			reason = resps[0].Reason
		}
		return "", fmt.Errorf("kill pid %d (%s) was left running: %s", pid, live.Comm, reason)
	}
	return fmt.Sprintf("killed pid %d (%s)", pid, live.Comm), nil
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
