package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/s-b-repo/cau/internal/posture"
	"github.com/s-b-repo/cau/internal/report"
	"github.com/s-b-repo/cau/internal/resources"
	"github.com/s-b-repo/cau/internal/safefs"
	"github.com/s-b-repo/cau/internal/trust"
	"github.com/s-b-repo/cau/scanner"
)

const (
	diagMaxLogBytes = 1 << 20 // read at most the last 1 MiB of the log file
	diagDefaultTail = 50
	diagMaxTail     = 500
)

var diagEnvNames = []string{
	"CAU_UPDATE_PUBKEY",
	"CAU_SELFTEST_PUBKEY",
	"CAU_MCP_TOKEN",
	"WAZUH_PASSWORD",
	"CAU_DASHBOARD_TOKEN",
	"CF_ACCESS_CLIENT_ID",
	"CF_ACCESS_CLIENT_SECRET",
	"CAU_AGENT_SECRET_FILE",
}

var (
	diagSecretKVRe     = regexp.MustCompile(`(?i)(\b(?:authorization|password|passwd|secret|token|id[_-]?token|refresh[_-]?token|access[_-]?token|hmac|sig|signature|cookie|set-cookie|api[_-]?key|x-api-key|private[_-]?key|x-cau-agent|x-cau-enroll-token|x-cau-agent-sig|cf-access-client-id|cf-access-client-secret|cf-access-jwt-assertion|sso[_-]?code|dsn|routing[_-]?key|client[_-]?secret|seed[_-]?[ab]?|totp\d*)\b["']?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;}"]+)`)
	diagQueryCodeRe    = regexp.MustCompile(`(?i)([?&](?:code|state)=)[^&\s"']+`)
	diagJWTRe          = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*`)
	diagBearerRe       = regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+`)
	diagPEMRe          = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	diagPEMTailRe      = regexp.MustCompile(`(?s)^.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	diagPEMHeadRe      = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*$`)
	diagURLUserinfoRe  = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s:@]+(?::[^/\s@]*)?@`)
	diagConnStringPWRe = regexp.MustCompile(`(?i)\b(pwd|password)\s*=\s*[^;\s]+`)
)

type diagReport struct {
	SchemaVersion string                     `json:"schema_version"`
	GeneratedAt   string                     `json:"generated_at"`
	Version       string                     `json:"version"`
	GoVersion     string                     `json:"go_version"`
	OS            string                     `json:"os"`
	Arch          string                     `json:"arch"`
	Hostname      string                     `json:"hostname,omitempty"`
	Config        diagConfigSummary          `json:"config"`
	Content       diagContentSummary         `json:"content"`
	Posture       posture.Report             `json:"posture"`
	KernelGuard   *posture.KernelGuardStatus `json:"kernel_guard,omitempty"`
	EnvPresence   map[string]string          `json:"env_presence"`
	LogTailPath   string                     `json:"log_tail_path,omitempty"`
	LogTail       []string                   `json:"log_tail,omitempty"`
	Notes         []string                   `json:"notes,omitempty"`
}

type diagConfigSummary struct {
	Path           string `json:"path"`
	Present        bool   `json:"present"`
	Valid          bool   `json:"valid"`
	Error          string `json:"error,omitempty"`
	ReportOnly     bool   `json:"report_only,omitempty"`
	Quarantine     bool   `json:"quarantine,omitempty"`
	Netblock       bool   `json:"netblock,omitempty"`
	BlockExe       bool   `json:"block_exe,omitempty"`
	Respond        string `json:"respond,omitempty"`
	SIEMConfigured bool   `json:"siem_configured,omitempty"`
	SIEMRedacted   string `json:"siem_redacted,omitempty"`
	ExcludeCount   int    `json:"exclude_count,omitempty"`
}

type diagContentSummary struct {
	DBPath      string `json:"db_path,omitempty"`
	DBCount     int    `json:"db_count"`
	RulesPath   string `json:"rules_path,omitempty"`
	RuleFiles   int    `json:"rule_files"`
	RuleCount   int    `json:"rule_count"`
	FuzzyPath   string `json:"fuzzy_path,omitempty"`
	FuzzyExists bool   `json:"fuzzy_exists"`
}

func diagUsage(w io.Writer) {
	fmt.Fprintf(w, `Usage: cau diag [flags]

Generates a read-only, redacted diagnostics bundle for support and operations.
Private keys, tokens, passwords, raw environment values, and raw config files
are never included.

Flags:
  --format <fmt>     json or tar.gz (default json)
  --output <path>    write bundle to this file (required for tar.gz)
  --config <path>    agent config path (default %s)
  --log <path>       defend JSONL log to tail and redact (default /var/log/cau/defend.jsonl on Linux)
  --tail <n>         maximum log lines to include (default %d, max %d; 0 disables)
  --db <path>        override signature database path
  --rules <path>     override YARA rules path
  --fuzzy-db <path>  override fuzzy signature database path
`, trust.DefaultConfigPathForOS(), diagDefaultTail, diagMaxTail)
}

func redactSecrets(s string) string {
	s = diagPEMRe.ReplaceAllString(s, "[REDACTED_PRIVATE_KEY]")
	s = diagPEMTailRe.ReplaceAllString(s, "[REDACTED_PRIVATE_KEY_TAIL]")
	s = diagPEMHeadRe.ReplaceAllString(s, "[REDACTED_PRIVATE_KEY]")
	s = diagURLUserinfoRe.ReplaceAllString(s, "${1}[REDACTED]@")
	s = diagQueryCodeRe.ReplaceAllString(s, "${1}[REDACTED]")
	s = diagJWTRe.ReplaceAllString(s, "[REDACTED_JWT]")
	s = diagBearerRe.ReplaceAllString(s, "Bearer [REDACTED]")
	s = diagSecretKVRe.ReplaceAllString(s, "${1}[REDACTED]")
	s = diagConnStringPWRe.ReplaceAllString(s, "${1}=[REDACTED]")
	return s
}

func redactURLForDiag(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		return redactSecrets(raw)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "[UNPARSEABLE_URL]"
	}
	if u.User != nil {
		u.User = url.User("REDACTED")
	}
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func readRedactedLogTail(path string, maxLines int) ([]string, string) {
	if path == "" || maxLines <= 0 {
		return nil, ""
	}
	f, fi, err := safefs.OpenNoFollow(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, "log file absent: " + path
		}
		return nil, "log file unreadable: " + redactSecrets(err.Error())
	}
	defer f.Close()
	if !fi.Mode().IsRegular() {
		return nil, "log path is not a regular file"
	}
	start := max(0, fi.Size()-diagMaxLogBytes)
	r := io.NewSectionReader(f, start, fi.Size()-start)
	data, err := io.ReadAll(io.LimitReader(r, diagMaxLogBytes))
	if err != nil {
		return nil, "log read error: " + redactSecrets(err.Error())
	}
	text := string(data)
	if start > 0 {
		if nl := strings.IndexByte(text, '\n'); nl >= 0 {
			text = text[nl+1:]
		}
	}
	// Redact across the full tail buffer before splitting so multi-line PEM
	// private keys are replaced as a unit rather than leaking middle lines.
	text = redactSecrets(text)
	lines := strings.Split(strings.TrimRight(text, "\r\n"), "\n")
	if len(lines) == 1 && lines[0] == "" {
		return nil, ""
	}
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	out := make([]string, len(lines))
	for i, line := range lines {
		out[i] = report.TermSafe(line)
	}
	return out, ""
}

func collectDiagConfig(cfgPath string) diagConfigSummary {
	sum := diagConfigSummary{Path: cfgPath}
	if cfgPath == "" {
		return sum
	}
	if _, err := os.Lstat(cfgPath); err != nil {
		if os.IsNotExist(err) {
			return sum
		}
		sum.Present = true
		sum.Error = redactSecrets(err.Error())
		return sum
	}
	sum.Present = true
	cfg, err := trust.LoadConfig(cfgPath)
	if err != nil {
		sum.Error = redactSecrets(err.Error())
		return sum
	}
	sum.Valid = true
	sum.ReportOnly = cfg.ReportOnly != nil && *cfg.ReportOnly
	sum.Quarantine = cfg.Quarantine != nil && *cfg.Quarantine
	sum.Netblock = cfg.Netblock != nil && *cfg.Netblock
	sum.BlockExe = cfg.BlockExe != nil && *cfg.BlockExe
	sum.Respond = cfg.Respond
	sum.SIEMConfigured = strings.TrimSpace(cfg.SIEM) != ""
	sum.SIEMRedacted = redactURLForDiag(cfg.SIEM)
	sum.ExcludeCount = len(cfg.ExcludePaths)
	return sum
}

func collectDiagContent(dbFlag, rulesFlag, fuzzyFlag string) (diagContentSummary, []string) {
	var cs diagContentSummary
	var notes []string
	if dbPath, _ := resources.Find(dbFlag, resources.EnvSignatures, resources.RelSignatures); dbPath != "" {
		cs.DBPath = dbPath
		if db, err := scanner.LoadSignatures(dbPath); err == nil {
			cs.DBCount = db.Count()
		} else {
			notes = append(notes, "signature db load error: "+redactSecrets(err.Error()))
		}
	}
	if rp, _ := resources.Find(rulesFlag, resources.EnvRules, resources.RelRules); rp != "" {
		cs.RulesPath = rp
		if ys, files, err := scanner.LoadYaraRules(rp); err == nil {
			cs.RuleFiles = files
			cs.RuleCount = ys.RuleCount()
			ys.Close()
		} else {
			notes = append(notes, "yara compile error: "+redactSecrets(err.Error()))
		}
	}
	if fp, _ := resources.Find(fuzzyFlag, resources.EnvFuzzy, resources.RelFuzzy); fp != "" {
		cs.FuzzyPath = fp
		if _, err := os.Stat(fp); err == nil {
			cs.FuzzyExists = true
		}
	}
	return cs, notes
}

func buildDiagReport(cfgPath, logPath string, tailLines int, dbFlag, rulesFlag, fuzzyFlag string) diagReport {
	host, _ := os.Hostname() // audit:ok best-effort host identifier for support bundle; empty omitted via omitempty
	envPresence := make(map[string]string, len(diagEnvNames))
	for _, k := range diagEnvNames {
		if _, ok := os.LookupEnv(k); ok {
			envPresence[k] = "set"
		} else {
			envPresence[k] = "unset"
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second) // audit:ok CLI entry point with bounded 10s posture read timeout
	defer cancel()
	content, notes := collectDiagContent(dbFlag, rulesFlag, fuzzyFlag)
	rep := diagReport{
		SchemaVersion: "1",
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		Version:       version,
		GoVersion:     runtime.Version(),
		OS:            runtime.GOOS,
		Arch:          runtime.GOARCH,
		Hostname:      host,
		Config:        collectDiagConfig(cfgPath),
		Content:       content,
		Posture:       posture.Read(ctx),
		EnvPresence:   envPresence,
		LogTailPath:   logPath,
		Notes:         notes,
	}
	if runtime.GOOS == "linux" {
		kg := posture.CheckKernelGuard(posture.KernelGuardRoots{})
		rep.KernelGuard = &kg
	}
	if tailLines > 0 && logPath != "" {
		lines, note := readRedactedLogTail(logPath, tailLines)
		rep.LogTail = lines
		if note != "" {
			rep.Notes = append(rep.Notes, note)
		}
	}
	return rep
}

func buildDiagTarGZ(rep diagReport) ([]byte, error) {
	jsonBytes, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return nil, err
	}
	jsonBytes = append(jsonBytes, '\n')
	var logBuf bytes.Buffer
	for _, line := range rep.LogTail {
		logBuf.WriteString(line)
		logBuf.WriteByte('\n')
	}
	var out bytes.Buffer
	gzw := gzip.NewWriter(&out)
	tw := tar.NewWriter(gzw)
	add := func(name string, data []byte) error {
		hdr := &tar.Header{
			Name:     name,
			Mode:     0o600,
			Size:     int64(len(data)),
			ModTime:  time.Now().UTC(),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}
	if err := add("diag.json", jsonBytes); err != nil {
		_ = tw.Close()
		_ = gzw.Close()
		return nil, err
	}
	if err := add("log-tail.txt", logBuf.Bytes()); err != nil {
		_ = tw.Close()
		_ = gzw.Close()
		return nil, err
	}
	if err := tw.Close(); err != nil {
		_ = gzw.Close()
		return nil, err
	}
	if err := gzw.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func defaultDiagLogPath() string {
	if runtime.GOOS == "linux" {
		return "/var/log/cau/defend.jsonl"
	}
	return ""
}

func cmdDiag(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("diag", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { diagUsage(stderr) }
	format := fs.String("format", "json", "output format: json or tar.gz")
	output := fs.String("output", "", "output file path (required for tar.gz)")
	cfgPath := fs.String("config", trust.DefaultConfigPathForOS(), "agent configuration file path")
	logPath := fs.String("log", defaultDiagLogPath(), "defend JSONL log file to tail and redact")
	tail := fs.Int("tail", diagDefaultTail, "maximum redacted log lines to include")
	dbFlag := fs.String("db", "", "signature database path")
	rulesFlag := fs.String("rules", "", "YARA rules path")
	fuzzyFlag := fs.String("fuzzy-db", "", "fuzzy signature database path")
	if err := fs.Parse(interspersed(fs, args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return report.ExitOK
		}
		return report.ExitUsage
	}
	if fs.NArg() != 0 {
		return fail(stderr, report.ExitUsage, "diag takes no positional arguments (got %q)", fs.Arg(0))
	}
	fmtMode := strings.ToLower(strings.TrimSpace(*format))
	if fmtMode != "json" && fmtMode != "tar.gz" {
		return fail(stderr, report.ExitUsage, "unknown format %q (want json or tar.gz)", *format)
	}
	if fmtMode == "tar.gz" && strings.TrimSpace(*output) == "" {
		return fail(stderr, report.ExitUsage, "--output is required for --format tar.gz")
	}
	tailN := *tail
	if tailN < 0 {
		tailN = 0
	}
	if tailN > diagMaxTail {
		tailN = diagMaxTail
	}
	rep := buildDiagReport(*cfgPath, *logPath, tailN, *dbFlag, *rulesFlag, *fuzzyFlag)
	var data []byte
	var err error
	if fmtMode == "tar.gz" {
		data, err = buildDiagTarGZ(rep)
	} else {
		data, err = json.MarshalIndent(rep, "", "  ")
		data = append(data, '\n')
	}
	if err != nil {
		return fail(stderr, report.ExitScanFailed, "diag: %v", err)
	}
	if strings.TrimSpace(*output) != "" {
		clean := filepath.Clean(*output)
		if err := safefs.WriteFileAtomic(clean, data, 0o600); err != nil {
			return fail(stderr, report.ExitScanFailed, "diag write %s: %v", clean, err)
		}
		return report.ExitOK
	}
	if _, err := stdout.Write(data); err != nil {
		return fail(stderr, report.ExitScanFailed, "diag write stdout: %v", err)
	}
	return report.ExitOK
}
