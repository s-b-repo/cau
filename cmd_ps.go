package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/s-b-repo/cau/internal/nativecmd"
	"github.com/s-b-repo/cau/internal/procscan"
	"github.com/s-b-repo/cau/internal/report"
)

func psUsage(w io.Writer) {
	fmt.Fprint(w, `Usage: cau ps [flags]

Point-in-time threat scan of the live process table. macOS and Windows scan
the command lines visible to the caller. Linux reads /proc for additional
evidence:
Read-only: it never injects, ptraces, signals, or stops a process. It flags
processes a benign system would not be running:

  - fileless / RAM-only execution (memfd, deleted binary, /dev/shm)
  - name masquerading / PID hijacking (a fake "btop", /tmp/sshd, [kworker] with
    a real userspace exe)
  - library-injection hooks (a .so mapped from /tmp, /dev/shm, a hidden or
    deleted path; a suspicious LD_PRELOAD / LD_LIBRARY_PATH)
  - malicious command lines (reverse shells, curl|bash, droppers)
  - network shells: an interpreter whose stdin and stdout are a live TCP
    connection, whatever its command line says
  - processes under ptrace; anonymous executable memory (context only)

Scanning alone never touches a process. --respond is what acts, and only on a
confirmed process: one carrying a conclusive finding (a network shell, memfd
execution, a masquerade, a reverse-shell or miner command line) or a combined
score of at least --respond-score. Everything else is reported and left running
for a human. PID 1, the responder and its ancestors are never touched.

  stop  SIGSTOP / NtSuspendProcess: the process freezes with its memory and
        sockets intact for forensics. On Unix, resume with 'kill -CONT <pid>'.
  kill  terminate a confirmed process. macOS requires task control access.

Without root most other users' processes are only partly readable; those fields
are skipped rather than failing the scan. Run with sudo for full visibility.

Flags:
  --format <fmt>     text or json (default text)
  --threshold <n>    per-process score to report (default 8)
  --respond <action> act on confirmed processes: stop or kill (default: report only)
  --respond-score <n> combined score that counts as confirmed (default 16)
  --interval <d>     re-scan every interval (e.g. 10s) until a termination signal
  --block-exe        with --respond: ask the kernel to refuse a confirmed process's
                     file through cau-kernel (never a system path or an interpreter)
  --kernel-bin <path> the cau-kernel binary --block-exe drives (default cau-kernel)
  --kernel-events <f> correlate the cau-kernel guard's event log with live
                      processes (the guard records the process's start time, so
                      an event is matched to the process it happened to)
  --feed <path>      abuse-intel feed to match process command lines against
  --proc-root <dir>  override /proc (testing). With --respond this needs
                      --allow-live-pids: fixture PIDs are signalled on the
                      live kernel
  --allow-live-pids  with --respond and a non-default --proc-root, signal the
                      live PIDs the fixture names (dangerous; testing only)

Exit codes: 0 nothing flagged, 1 one or more processes flagged, 2 unavailable
or incomplete collection, 4 usage.
`)
}

func cmdPs(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ps", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { psUsage(stderr) }
	format := fs.String("format", "text", "output format: text or json")
	threshold := fs.Int("threshold", procscan.DefaultThreshold, "per-process score to report")
	feedPath := fs.String("feed", "", "abuse-intel feed file to match process command lines against")
	procRoot := fs.String("proc-root", "", "override /proc (testing)")
	respond := fs.String("respond", "", "act on confirmed processes: stop or kill (default: report only)")
	respondScore := fs.Int("respond-score", procscan.DefaultRespondScore, "combined score that counts as confirmed")
	interval := fs.Duration("interval", 0, "re-scan every interval until a termination signal; 0 scans once")
	blockExe := fs.Bool("block-exe", false, "with --respond: ask the kernel to refuse a confirmed process's file")
	allowLivePids := fs.Bool("allow-live-pids", false, "with --respond and a non-default --proc-root, signal the live PIDs the fixture names")
	kernelBin := fs.String("kernel-bin", "cau-kernel", "the cau-kernel binary --block-exe drives")
	kernelEvents := fs.String("kernel-events", "", "cau-kernel guard event log (JSON lines) to correlate with live processes")
	if err := fs.Parse(interspersed(fs, args)); err != nil {
		return report.ExitUsage
	}
	if *format != "text" && *format != "json" {
		return fail(stderr, report.ExitUsage, "--format must be text or json")
	}
	if *threshold < 1 {
		return fail(stderr, report.ExitUsage, "--threshold must be at least 1")
	}

	action := procscan.Action(*respond)
	if action != "" && action != procscan.ActionStop && action != procscan.ActionKill {
		return fail(stderr, report.ExitUsage, "--respond must be stop or kill")
	}
	if *interval < 0 {
		return fail(stderr, report.ExitUsage, "--interval must not be negative")
	}
	if *blockExe && action == "" {
		return fail(stderr, report.ExitUsage, "--block-exe needs --respond")
	}
	// A fixture --proc-root names PIDs that the responder then signals on the
	// live kernel: process identity is read from the fixture, but SIGSTOP /
	// SIGKILL reach whatever really holds those PIDs. Mirrors the defend
	// warning for the same shape, and requires an explicit acknowledgement.
	if action != "" && *procRoot != "" && *procRoot != "/proc" {
		fmt.Fprintf(stderr, "[WARN] --proc-root is %s, not /proc, so process identity is read from a fixture while "+
			"signals still reach this kernel: fixture PIDs are signalled on the live kernel\n", *procRoot)
		if !*allowLivePids {
			return fail(stderr, report.ExitUsage, "--respond with a non-default --proc-root signals live PIDs named by the fixture; pass --allow-live-pids to acknowledge that")
		}
	}
	native := runtime.GOOS != "linux" && runtime.GOOS != "android" && (*procRoot == "" || *procRoot == "/proc")
	if native && (*kernelEvents != "" || *blockExe || (action != "" && runtime.GOOS != "windows" && runtime.GOOS != "darwin")) {
		return fail(stderr, report.ExitUsage, "desktop process response supports --respond stop or kill; kernel events and executable blocking require Linux")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM) // audit:ok standalone CLI context cancelled by signals
	defer stop()
	feed := loadFeedQuiet(*feedPath)
	code := report.ExitOK
	cycle := func() {
		opts := procscan.Options{Threshold: *threshold, ProcRoot: *procRoot, Intel: feed, Context: ctx}
		if *kernelEvents != "" {
			events, err := procscan.LoadKernelEvents(*kernelEvents)
			if err != nil {
				fmt.Fprintf(stderr, "[warn] %v\n", err)
			}
			opts.KernelEvents = events
		}
		res := procscan.Scan(opts)
		var responses []procscan.Response
		if action != "" {
			ro := procscan.RespondOptions{Action: action, MinScore: *respondScore, ProcRoot: *procRoot}
			if *blockExe {
				ro.BlockExe = func(exe string) error { return kernelBlock(*kernelBin, exe) }
			}
			responses = procscan.Respond(res, ro)
		}
		// A watch prints only what it found; a one-shot always reports.
		if *interval > 0 && len(res.Flagged) == 0 && (!native || len(res.Warnings) == 0) {
			return
		}
		if c := writePsReport(stdout, stderr, *format, res, responses); c != report.ExitOK {
			code = c
		}
	}
	if *interval == 0 {
		cycle()
		return code
	}
	status := func(f string, a ...interface{}) { fmt.Fprintf(stderr, f+"\n", a...) }
	scanLoop(*interval, func() { runCycle(cycle, status) }, ctx.Done())
	return report.ExitOK
}

// psReport is the JSON document: the scan plus what was done about it.
type psReport struct {
	*procscan.Result
	Responses []procscan.Response `json:"responses,omitempty"`
}

func writePsReport(stdout, stderr io.Writer, format string, res *procscan.Result, responses []procscan.Response) int {
	if format == "json" {
		if err := writeJSON(stdout, psReport{res, responses}); err != nil {
			return fail(stderr, report.ExitRunFailed, "%v", err)
		}
	} else {
		if res.Source != "" {
			fmt.Fprintf(stdout, "Provider          : %s (%s)\n", res.Source, res.Coverage)
		}
		fmt.Fprintf(stdout, "Processes scanned : %d\n", res.Scanned)
		if res.Unreadable > 0 {
			fmt.Fprintf(stdout, "Unreadable        : %d (run as root for full visibility)\n", res.Unreadable)
		}
		fmt.Fprintf(stdout, "Threshold         : %d\n", res.Threshold)
		fmt.Fprintf(stdout, "Flagged           : %d\n", len(res.Flagged))
		if res.KernelSeen > 0 {
			fmt.Fprintf(stdout, "Kernel guard      : %d exec(s) seen, %d refused\n", res.KernelSeen, res.KernelRefused)
		}
		for _, w := range res.Warnings {
			fmt.Fprintf(stdout, "  [warn] %s\n", report.TermSafe(w))
		}
		for _, p := range res.Flagged {
			fmt.Fprintln(stdout)
			fmt.Fprintf(stdout, " [!] PID %d (%s) score %d\n", p.PID, report.TermSafe(p.Comm), p.Score)
			if p.Exe != "" {
				fmt.Fprintf(stdout, "     exe     : %s\n", report.TermSafe(p.Exe))
			}
			if p.Cmdline != "" {
				fmt.Fprintf(stdout, "     cmdline : %s\n", truncStr(report.TermSafe(p.Cmdline), 120))
			}
			for _, f := range p.Findings {
				tag := ""
				if f.Technique != "" {
					tag = "  (" + f.Technique + ")"
				}
				fmt.Fprintf(stdout, "     [%s] %d%s\n", f.Class, f.Score, tag)
				detail := f.Detail
				if f.Evidence != "" {
					detail += ": " + f.Evidence
				}
				fmt.Fprintf(stdout, "       %s\n", truncStr(report.TermSafe(detail), 200))
			}
		}
		if len(res.Flagged) == 0 && (res.Coverage == "" || res.Coverage == "command-line") {
			fmt.Fprintln(stdout, "\n No suspicious processes found.")
		} else if len(res.Flagged) > 0 {
			fmt.Fprintln(stdout, "\n *** SUSPICIOUS PROCESSES FOUND — INVESTIGATE BEFORE TRUSTING THIS HOST ***")
		}
		for _, r := range responses {
			fmt.Fprintf(stdout, " [response] %s\n", report.TermSafe(r.String()))
		}
	}

	if len(res.Flagged) > 0 {
		return report.ExitThreat
	}
	if res.Coverage == "unavailable" || res.Coverage == "unsupported" || res.Coverage == "partial" {
		return report.ExitScanFailed
	}
	return report.ExitOK
}

// resolveKernelBinIn resolves the cau-kernel binary without ever searching
// the caller's PATH: an explicit path (with a separator) is made absolute,
// a bare name is looked up beside the running executable first (the sibling
// the packaging installs), then in the trusted directories. Unresolvable
// fails visibly rather than executing whatever PATH finds.
func resolveKernelBinIn(bin, exeDir string, trustedDirs []string) (string, error) {
	if strings.ContainsRune(bin, filepath.Separator) {
		return nativecmd.ResolveInDirs(bin, trustedDirs)
	}
	if exeDir != "" {
		if resolved, err := nativecmd.ResolveInDirs(filepath.Join(exeDir, bin), trustedDirs); err == nil {
			return resolved, nil
		}
	}
	return nativecmd.ResolveInDirs(bin, trustedDirs)
}

func resolveKernelBin(bin string) (string, error) {
	exeDir := ""
	if exe, err := os.Executable(); err == nil {
		exeDir = filepath.Dir(exe)
	}
	return resolveKernelBinIn(bin, exeDir, nativecmd.TrustedDirs)
}

func runKernelBin(ctx context.Context, bin string, args ...string) ([]byte, error) {
	resolved, err := resolveKernelBin(bin)
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, resolved, args...)
	cmd.Env = nativecmd.FixedEnv()
	return cmd.CombinedOutput()
}

// kernelBlock asks the kernel guard to refuse a file. It shells out rather than
// linking cilium/ebpf, so `cau` stays buildable anywhere and a host with no
// guard gets a clear error rather than a missing feature.
func kernelBlock(bin, path string) error {
	// An alert waits for its response, so a wedged helper must not wait for ever.
	ctx, cancel := context.WithTimeout(context.Background(), kernelBlockTimeout) // audit:ok no caller holds a context here, and this deadline is what bounds the call
	defer cancel()
	out, err := runKernelBin(ctx, bin, "enforce", "block", path)
	if err != nil {
		return fmt.Errorf("%s enforce block: %v: %s", bin, err, strings.TrimSpace(string(out)))
	}
	return nil
}

const kernelBlockTimeout = 30 * time.Second

// kernelGuardCanBlock reports whether the guard this engine shells out to would
// actually refuse a file if asked.
//
// `cau-kernel enforce block <path>` denies one inode through lsm/file_open, and
// that program is only loaded when the operator started the guard as
// `enforce run --core <lsm_fileopen.bpf.o>`. It is a separate, opt-in residency
// from the one that ships by default: `enforce run` attaches the global
// execution-freeze latch and carries no per-inode policy. Without the CO-RE
// program every block attempt fails with "no resident enforcer is running".
//
// Ask, rather than assume, so the engine reports this once at startup instead of
// failing per incident the way the network layer already reports a host with no
// firewall: an operator reading "block-exe armed" on a host where it cannot work
// is the same untruth the netblock warning exists to prevent.
func kernelGuardCanBlock(bin string) error {
	// Same standing as kernelBlock: no caller holds a context here, and this
	// deadline is what bounds the startup probe.
	ctx, cancel := context.WithTimeout(context.Background(), kernelBlockTimeout) // audit:ok no caller holds a context here, and this deadline bounds the one-shot startup probe
	defer cancel()
	out, err := runKernelBin(ctx, bin, "enforce", "status")
	if err != nil {
		return fmt.Errorf("%s enforce status: %v: %s", bin, err, strings.TrimSpace(string(out)))
	}
	// The pinned control map is what `enforce block` writes to, so without it the
	// command cannot refuse anything however successfully it runs.
	if strings.Contains(string(out), "no resident enforcer") {
		return fmt.Errorf("the guard has no resident enforcer: start `cau-kernel enforce run --core lsm_fileopen.bpf.o` to make per-file blocks possible")
	}
	return nil
}

// kernelGuardAuditNote inspects `cau-kernel enforce status` and returns a
// human-readable warning when netshell or memfd guards are running in audit-only
// mode (logging events without refusing execution), or "" when enforcing or
// unavailable.
func kernelGuardAuditNote(bin string) string {
	ctx, cancel := context.WithTimeout(context.Background(), kernelBlockTimeout) // audit:ok bounded one-shot status probe at daemon startup
	defer cancel()
	out, err := runKernelBin(ctx, bin, "enforce", "status")
	if err != nil { // audit:ok unavailable kernel helper returns empty advisory note
		return ""
	}
	text := string(out)
	low := strings.ToLower(text)
	if strings.Contains(low, "audit") {
		return "cau-kernel guard reports audit-only mode (exec attempts are logged and frozen post-exec rather than refused at execve); switch netshell/memfd guards to enforce mode for pre-execution prevention"
	}
	return ""
}

func truncStr(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}
