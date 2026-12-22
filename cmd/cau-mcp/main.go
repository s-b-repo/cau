// Command cau-mcp serves the CAU detection engine over the Model Context
// Protocol (JSON-RPC 2.0 on stdio). An MCP client — an LLM agent or an IDE —
// drives the engine through bounded tools (scan, explain, test/draft rules,
// peel, firmware and boot-chain inventory, hardware identity, evaluation
// summaries, coverage and the honesty index) with file access confined to the
// roots passed on the command line. The surface is analysis only: nothing
// here executes, quarantines, blocks or kills, so `cau defend`, `cau net` and
// quarantine are deliberately not exposed.
//
// No competitor ships an AV engine as MCP; this is the Phase 3 surface.
package main

import (
	"crypto/ed25519"
	"crypto/tls"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/s-b-repo/cau/internal/mcp"
	"github.com/s-b-repo/cau/internal/resources"
	"github.com/s-b-repo/cau/internal/safefs"
	"github.com/s-b-repo/cau/internal/selftest"
	"github.com/s-b-repo/cau/scanner"
	"github.com/s-b-repo/cau/scanner/static"
)

// version is overridden at build time: -ldflags "-X main.version=v1.2.3".
var version = "0.1.0-dev"

const (
	serverName = "cau-mcp"
	httpPath   = "/mcp"
)

// Defaults the honesty index reads when they exist in the working directory,
// the same ones `cau honesty` uses: the committed evaluation baseline and the
// committed coverage expectation.
const (
	honestyDefaultEval   = "baselines/smoke.json"
	honestyDefaultExpect = "baselines/attack-coverage.txt"
)

// envSelftestKey names the environment variable `cau selftest` reads the
// pinned public key from.
const envSelftestKey = "CAU_SELFTEST_PUBKEY"

// envMCPToken names the environment variable the HTTP bearer token is read
// from when --token is not given.
const envMCPToken = "CAU_MCP_TOKEN"

// maxPubKeyBytes bounds a public key file: a hex Ed25519 key is 64 characters.
const maxPubKeyBytes = 4096

// stringList collects a repeatable flag (--root a --root b).
type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ", ") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

func fileExists(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular()
}

// resolvePubkey reads the baseline-verification key from the flag or the
// environment. A key that was supplied and cannot be used is reported, not
// quietly downgraded to "no key": the honesty index says the signature was
// not checked and why.
func resolvePubkey(file string) (ed25519.PublicKey, string) {
	var raw []byte
	var origin string
	switch {
	case file != "":
		b, err := safefs.ReadOperatorFile(file, maxPubKeyBytes, 5*time.Second)
		if err != nil {
			return nil, fmt.Sprintf("reading the public key %s: %v", file, err)
		}
		raw, origin = b, file
	case os.Getenv(envSelftestKey) != "":
		raw, origin = []byte(os.Getenv(envSelftestKey)), "$"+envSelftestKey
	default:
		return nil, ""
	}
	k, err := selftest.ParsePublicKey(raw)
	if err != nil {
		return nil, fmt.Sprintf("the public key in %s is not usable: %v", origin, err)
	}
	return k, ""
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin *os.File, stdout, stderr *os.File) int {
	fs := flag.NewFlagSet(serverName, flag.ContinueOnError)
	fs.SetOutput(stderr)

	var roots stringList
	fs.Var(&roots, "root", "allowed scan root for file-touching tools (repeatable); without any, file tools are disabled")
	db := fs.String("db", "", "signature database (default: auto-discovered)")
	rules := fs.String("rules", "", "YARA rule file or directory (default: auto-discovered)")
	fuzzyDB := fs.String("fuzzy-db", "", "fuzzy signature database (default: auto-discovered)")
	noYara := fs.Bool("no-yara", false, "disable YARA")
	noStatic := fs.Bool("no-static", false, "disable the static structural pass")
	noStego := fs.Bool("no-stego", false, "disable the invisible-codepoint pass")
	noEncChain := fs.Bool("no-encchain", false, "disable the encoded-executable pass")
	noLNK := fs.Bool("no-lnk", false, "disable the Windows Shell Link (.lnk) pass")
	noOLE := fs.Bool("no-ole", false, "disable the OLE compound-file (VBA macro) pass")
	noPDF := fs.Bool("no-pdf", false, "disable the PDF malicious-document pass")
	noISO := fs.Bool("no-iso", false, "disable the ISO 9660 malicious-container pass")
	noPkg := fs.Bool("no-pkg", false, "disable the Linux software-package pass (.deb/.rpm/Arch/Flatpak/AppImage/PKGBUILD)")
	noPeel := fs.Bool("no-peel", false, "disable the obfuscation-chain peeler")
	noTradecraft := fs.Bool("no-tradecraft", false, "disable the behavioural pass over scripts and payload bytes")
	noHeur := fs.Bool("no-heuristics", false, "disable the string/API heuristics")
	noFusion := fs.Bool("no-fusion", false, "disable the fusion lattice")
	yaraTimeout := fs.Duration("yara-timeout", 10*time.Second, "per-file YARA scan budget")
	maxBytes := fs.Int64("max-bytes", mcp.DefaultMaxBytes, "per-file size cap for file tools")
	maxFiles := fs.Int("max-files", mcp.DefaultMaxDirFiles, "max files a single scan_dir may enumerate")
	httpAddr := fs.String("http", "", "serve the streamable-HTTP transport on this address (e.g. 127.0.0.1:8923) instead of stdio")
	httpToken := fs.String("token", "", "bearer token required on HTTP requests (Authorization: Bearer <token>); prefer --token-file or $"+envMCPToken+" so the token is not exposed in /proc/pid/cmdline")
	httpTokenFile := fs.String("token-file", "", "file holding the HTTP bearer token (mode 0600); overrides $"+envMCPToken)
	tlsCert := fs.String("tls-cert", "", "TLS certificate PEM file for HTTPS when --http is set")
	tlsKey := fs.String("tls-key", "", "TLS private key PEM file for HTTPS when --http is set")
	expect := fs.String("expect", "", "coverage expectation file for the honesty index (default: "+honestyDefaultExpect+" if present)")
	evalPath := fs.String("eval", "", "evaluation report written by `cau eval run --out`, for the honesty index (default: "+honestyDefaultEval+" if present)")
	manifest := fs.String("manifest", "", "integrity baseline for the honesty index (default: integrity.json next to the signature DB)")
	pubKeyFile := fs.String("pubkey", "", "Ed25519 public key (hex) to verify the integrity baseline's signature (also read from $"+envSelftestKey+")")
	showVersion := fs.Bool("version", false, "print version and exit")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Fprintf(stdout, "%s %s\n", serverName, version)
		return 0
	}

	logf := func(format string, a ...interface{}) {
		fmt.Fprintf(stderr, "[cau-mcp] "+format+"\n", a...)
	}

	// ── signature database (required) ──
	dbPath, searched := resources.Find(*db, resources.EnvSignatures, resources.RelSignatures)
	if dbPath == "" {
		logf("signature database not found; pass --db or set %s (searched: %s)", resources.EnvSignatures, strings.Join(searched, ", "))
		return 1
	}
	sigDB, err := scanner.LoadSignatures(dbPath)
	if err != nil {
		logf("loading signatures: %v", err)
		return 1
	}
	logf("loaded %d hash signatures from %s", sigDB.Count(), dbPath)

	// ── YARA (optional) ──
	var ys *scanner.YaraScanner
	rulesPath := ""
	if !*noYara {
		rp, searched := resources.Find(*rules, resources.EnvRules, resources.RelRules)
		switch {
		case rp == "" && *rules == "":
			logf("YARA rules not found, YARA disabled (searched: %s)", strings.Join(searched, ", "))
		case rp == "":
			logf("YARA rules not found at %s", *rules)
			return 1
		default:
			var files int
			ys, files, err = scanner.LoadYaraRules(rp, scanner.WithTimeout(*yaraTimeout),
				scanner.WithWarnFunc(func(f string, a ...interface{}) { logf("[warn] "+f, a...) }))
			if err != nil {
				logf("YARA: %v", err)
				return 1
			}
			defer ys.Close()
			rulesPath = rp
			logf("compiled %d YARA rules from %d file(s) at %s", ys.RuleCount(), files, rp)
		}
	}

	// ── fuzzy DB (optional) ──
	var fuzzy *static.FuzzyDB
	if !*noStatic {
		if fp, _ := resources.Find(*fuzzyDB, resources.EnvFuzzy, resources.RelFuzzy); fp != "" {
			if fuzzy, err = static.LoadFuzzyDB(fp); err != nil {
				logf("loading fuzzy DB: %v", err)
				return 1
			}
			logf("loaded %d fuzzy signatures from %s", fuzzy.Count(), fp)
		}
	}

	engine := scanner.NewDefaultEngine()
	engine.DB = sigDB
	engine.Yara = ys
	engine.Heuristics = !*noHeur
	engine.Static = !*noStatic
	engine.FuzzyDB = fuzzy
	engine.Stego = !*noStego
	engine.EncChain = !*noEncChain
	engine.LNK = !*noLNK
	engine.OLE = !*noOLE
	engine.PDF = !*noPDF
	engine.ISO = !*noISO
	engine.LinuxPkg = !*noPkg
	engine.Peel = !*noPeel
	engine.PeelIndicators = !*noPeel
	engine.Tradecraft = !*noTradecraft
	engine.NoFusion = *noFusion

	// ── sandbox ──
	sandbox, warnings, err := mcp.NewSandbox(mcp.SandboxConfig{
		Roots:       roots,
		MaxBytes:    *maxBytes,
		MaxDirFiles: *maxFiles,
	})
	if err != nil {
		logf("sandbox: %v", err)
		return 1
	}
	for _, w := range warnings {
		logf("[warn] sandbox: %s", w)
	}
	if len(roots) == 0 {
		logf("no --root given: the file tools (scan_file, scan_dir, explain_verdict, peel_file, firmware_image, boot_scan, hardware_identity, eval_report) are disabled; hash, rule, coverage and honesty tools still work")
	} else {
		logf("scan roots: %s", strings.Join(sandbox.Roots(), ", "))
	}

	// ── honesty index inputs (operator paths, never client-supplied) ──
	if *expect == "" && fileExists(honestyDefaultExpect) {
		*expect = honestyDefaultExpect
	}
	if *evalPath == "" && fileExists(honestyDefaultEval) {
		*evalPath = honestyDefaultEval
	}
	pubKey, pubKeyErr := resolvePubkey(*pubKeyFile)
	if pubKeyErr != "" {
		logf("[warn] %s", pubKeyErr)
	}

	// The HTTP bearer token: --token wins over --token-file, which wins over
	// $CAU_MCP_TOKEN. Reading from a file or env var avoids exposing the token
	// in /proc/<pid>/cmdline.
	token := *httpToken
	if token == "" && *httpTokenFile != "" {
		b, terr := safefs.ReadOperatorFile(*httpTokenFile, 4096, 5*time.Second)
		if terr != nil {
			logf("reading --token-file %s: %v", *httpTokenFile, terr)
			return 1
		}
		token = strings.TrimSpace(string(b))
	}
	if token == "" {
		token = os.Getenv(envMCPToken)
	}

	srv := mcp.NewServer(mcp.Deps{
		Engine:       engine,
		Yara:         ys,
		SigDB:        sigDB,
		FuzzyDB:      fuzzy,
		Sandbox:      sandbox,
		Info:         mcp.ServerInfo{Name: serverName, Version: version},
		RulesPath:    rulesPath,
		SigDBPath:    dbPath,
		ExpectPath:   *expect,
		EvalPath:     *evalPath,
		ManifestPath: *manifest,
		PubKey:       pubKey,
		PubKeyErr:    pubKeyErr,
		HTTPToken:    token,
	})

	if *httpAddr != "" {
		// A non-loopback bind without a token is a refusal, not a warning:
		// the previous behaviour logged once and served anyone who could
		// reach the socket, sandbox included.
		if err := mcp.CheckHTTPBind(*httpAddr, token); err != nil {
			logf("%v", err)
			return 1
		}
		mux := http.NewServeMux()
		mux.Handle(httpPath, srv.HTTPHandler())
		httpSrv := &http.Server{
			Addr:              *httpAddr,
			Handler:           mux,
			ReadHeaderTimeout: 10 * time.Second,
			// No WriteTimeout: a scan_dir legitimately takes minutes.
			ReadTimeout: 30 * time.Second,
			IdleTimeout: 2 * time.Minute,
		}
		if token != "" {
			logf("serving MCP over HTTP on %s%s (protocol %s, bearer token required)", *httpAddr, httpPath, mcp.ProtocolVersion)
		} else {
			logf("serving MCP over HTTP on %s%s (protocol %s, loopback only, no token configured: add_signature over HTTP is refused)", *httpAddr, httpPath, mcp.ProtocolVersion)
		}
		if host, _, _ := net.SplitHostPort(*httpAddr); !mcp.IsLoopbackHost(host) {
			logf("[warn] bound to a non-loopback address: the bearer token is the only credential between a caller and the --root sandbox")
		}
		if (*tlsCert != "") != (*tlsKey != "") {
			logf("--tls-cert and --tls-key must both be given together")
			return 1
		}
		if *tlsCert != "" {
			httpSrv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
			logf("serving MCP over HTTPS (TLS) on %s%s", *httpAddr, httpPath)
			if err := httpSrv.ListenAndServeTLS(*tlsCert, *tlsKey); err != nil {
				logf("https serve: %v", err)
				return 1
			}
			return 0
		}
		if err := httpSrv.ListenAndServe(); err != nil {
			logf("http serve: %v", err)
			return 1
		}
		return 0
	}

	logf("serving MCP on stdio (protocol %s)", mcp.ProtocolVersion)
	if err := srv.Serve(stdin, stdout); err != nil {
		logf("serve: %v", err)
		return 1
	}
	return 0
}
