package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/s-b-repo/cau/internal/correlate"
	"github.com/s-b-repo/cau/internal/forward"
	"github.com/s-b-repo/cau/internal/forward/collector"
	"github.com/s-b-repo/cau/internal/forward/wazuh"
	"github.com/s-b-repo/cau/internal/netblock"
	"github.com/s-b-repo/cau/internal/parallel"
	"github.com/s-b-repo/cau/internal/pqicmp"
	"github.com/s-b-repo/cau/internal/procscan"
	"github.com/s-b-repo/cau/internal/quarantine"
	"github.com/s-b-repo/cau/internal/report"
	"github.com/s-b-repo/cau/internal/trust"
)

// act responds to and reports a batch of fresh incidents.
//
// The reports are deferred because join has already marked these incidents raised:
// a response that panics must not take the only record of them with it.
func (d *defender) act(fresh []correlate.Incident, ps *procscan.Result, inOrder bool) {
	actions := make([][]string, len(fresh))
	if inOrder {
		defer func() {
			for i := range fresh {
				d.emit(fresh[i], actions[i])
			}
		}()
	}
	parallel.For(len(fresh), defendResponders, func(i int) {
		if !inOrder {
			defer func() { d.emit(fresh[i], actions[i]) }()
		}
		actions[i] = d.respond(fresh[i], ps)
	})
}

func (d *defender) processRespondOptions() procscan.RespondOptions {
	ro := procscan.RespondOptions{Action: d.action, MinScore: 1, ProcRoot: d.procRoot}
	if d.blockExe {
		ro.BlockExe = func(exe string) error { return kernelBlock(d.kernelBin, exe) }
	}
	return ro
}

// respond carries out what the incident permits, every action at once. The policy
// is in correlate.PlanFor; the guards that protect the host stay in procscan.Respond.
func (d *defender) respond(inc correlate.Incident, ps *procscan.Result) []string {
	plan := correlate.PlanFor(inc)
	var steps []func() []string
	var failed atomic.Bool
	if d.action != "" && len(plan.Stop) > 0 {
		ro := d.processRespondOptions()
		if ps != nil && ps.Source != "" {
			matched := map[int]bool{}
			for _, p := range ps.Flagged {
				if !slices.Contains(plan.Stop, p.PID) {
					continue
				}
				matched[p.PID] = true
				steps = append(steps, func() []string {
					var done []string
					target := *ps
					target.Flagged = []procscan.Process{p}
					for _, r := range procscan.Respond(&target, ro) {
						done = append(done, r.String())
					}
					return done
				})
			}
			// Network-only confirmed incidents on desktop hosts may name a PID
			// that procscan did not flag on its own; stop it via procscan.Lookup
			// when its identity is verified.
			for _, pid := range plan.Stop {
				if matched[pid] {
					continue
				}
				steps = append(steps, func() []string {
					identities := plan.StopIdentities[pid]
					p, ok := procscan.Lookup(d.procRoot, pid)
					if !ok {
						return []string{fmt.Sprintf("not stopped: pid %d is gone or unreadable", pid)}
					}
					if len(identities) > 0 && !slices.ContainsFunc(identities, func(id correlate.ProcessIdentity) bool {
						return (id.StartTicks == 0 || id.StartTicks == p.StartTicks) && (id.Exe == "" || id.Exe == p.Exe)
					}) {
						return []string{fmt.Sprintf("left pid %d: process changed since the scan", pid)}
					}
					p.Score = 1
					var done []string
					for _, r := range procscan.Respond(&procscan.Result{Flagged: []procscan.Process{p}}, ro) {
						done = append(done, r.String())
					}
					return done
				})
			}
		} else if !d.desktopHost {
			for _, pid := range plan.Stop {
				steps = append(steps, func() []string {
					identities := plan.StopIdentities[pid]
					if len(identities) == 0 {
						return []string{fmt.Sprintf("left pid %d: scan did not verify its identity", pid)}
					}
					p, ok := procscan.Lookup(d.procRoot, pid)
					if !ok {
						return []string{fmt.Sprintf("not stopped: pid %d is gone, so there is nothing left to signal", pid)}
					}
					if !slices.ContainsFunc(identities, func(id correlate.ProcessIdentity) bool {
						return id.StartTicks == p.StartTicks && id.Exe == p.Exe
					}) {
						return []string{fmt.Sprintf("left pid %d: process changed since the scan", pid)}
					}
					// Respond rechecks the confirmed process's identity and ancestry.
					p.Score = 1
					var done []string
					for _, r := range procscan.Respond(&procscan.Result{Flagged: []procscan.Process{p}}, ro) {
						done = append(done, r.String())
					}
					return done
				})
			}
		}
	}
	for _, peer := range plan.Block {
		if d.blocker == nil {
			break
		}
		steps = append(steps, func() []string {
			what, err := d.blocker.Block(peer, "incident "+inc.ID+": "+inc.Why)
			if err != nil {
				failed.Store(true)
				return []string{"not blocked: " + err.Error()}
			}
			return []string{what}
		})
	}
	for _, f := range plan.Quarantine {
		switch {
		case d.quarantine:
			steps = append(steps, func() []string {
				outcome, retryable := d.quarantineFileChecked(f, inc)
				var res []string
				if outcome != "" {
					res = append(res, outcome)
				}
				if retryable {
					failed.Store(true)
				}
				// If quarantine did not remove the file (e.g. read-only mount,
				// permission error, or hardlinked copy) and kernel blocking is
				// enabled, fall back to blocking its inode in cau-kernel.
				if d.blockExe && !isSelfExecutable(f) && (retryable || strings.HasPrefix(outcome, "not quarantined:") || strings.HasPrefix(outcome, "quarantine failed:")) {
					if err := kernelBlock(d.kernelBin, f); err != nil {
						res = append(res, "kernel block fallback failed: "+err.Error())
					} else {
						res = append(res, "kernel refuses "+f)
					}
				}
				return res
			})
		case d.blockExe:
			steps = append(steps, func() []string {
				if isSelfExecutable(f) {
					return []string{"left " + f + " unblocked: refusing to block the running agent binary"}
				}
				if err := kernelBlock(d.kernelBin, f); err != nil {
					failed.Store(true)
					return []string{"kernel block failed: " + err.Error()}
				}
				return []string{"kernel refuses " + f}
			})
		}
	}
	// Each step's outcome is kept separately: a process that was killed has to be
	// reported as killed even if the quarantine beside it panicked.
	done := make([][]string, len(steps))
	var crashed atomic.Bool
	parallel.For(len(steps), len(steps), func(i int) {
		defer func() {
			if r := recover(); r != nil {
				crashed.Store(true)
				done[i] = []string{fmt.Sprintf("response step crashed: %v", r)}
			}
		}()
		done[i] = steps[i]()
	})
	if crashed.Load() {
		d.alertCrash("response")
	}
	if failed.Load() {
		d.retryLater(inc)
	}
	return slices.Concat(done...)
}

func (d *defender) quarantineFile(path string, inc correlate.Incident) string {
	outcome, _ := d.quarantineFileChecked(path, inc)
	return outcome
}

func isSelfExecutable(path string) bool {
	if path == "" {
		return false
	}
	selfExe, err := os.Executable()
	if err != nil || selfExe == "" {
		return false
	}
	if resolved, err := filepath.EvalSymlinks(selfExe); err == nil {
		selfExe = resolved
	}
	target := path
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		target = resolved
	}
	if filepath.Clean(selfExe) == filepath.Clean(target) {
		return true
	}
	selfInfo, err1 := os.Stat(selfExe)
	targetInfo, err2 := os.Stat(target)
	return err1 == nil && err2 == nil && os.SameFile(selfInfo, targetInfo)
}

func (d *defender) quarantineFileChecked(path string, inc correlate.Incident) (string, bool) {
	// Never quarantine the running agent binary itself (e.g. when running from
	// a temp directory or matching embedded signature/rule strings in a test
	// binary). Process response already protects os.Getpid() and its ancestors.
	if isSelfExecutable(path) {
		return "left " + path + " in place: refusing to quarantine the running agent binary", false
	}
	// Two incidents can name one file: new evidence raises it again while the
	// first response is still moving it.
	lock := d.acting.of(path)
	lock.Lock()
	defer lock.Unlock()
	fi, err := os.Lstat(path)
	if err != nil {
		return "nothing to quarantine at " + path, false // a deleted or memfd binary
	}
	// The evidence may be about the bytes a process is running, and the file at this
	// path now may be something else: moved there, restored, or named to be mistaken
	// for it. Only the file's own verdict can send it to the vault.
	d.scanFile(path, path)
	d.mu.Lock()
	entry := d.files[path]
	d.mu.Unlock()
	if !entry.hit || entry.digest == "" {
		return "left " + path + " in place: the evidence was not about the file there now", false
	}
	if fi.Size() > defendLargeVault {
		d.vault <- struct{}{}
		defer func() { <-d.vault }()
	}
	s, err := quarantine.Open(d.store)
	if err != nil {
		return "quarantine failed: " + err.Error(), true
	}
	if _, err := s.QuarantineVerified(path, "incident "+inc.ID+": "+inc.Why, entry.digest); err != nil {
		return "quarantine failed: " + err.Error(), true
	}
	d.forget(path)
	// This incident is over. Its fingerprint is about the path, so left in place it
	// would silence the same file written there again, which is a new attack.
	d.mu.Lock()
	d.unraise(inc.Fingerprint())
	d.mu.Unlock()
	// A scan in flight would put the verdict back. Queued behind it, this one
	// finds nothing there and clears it.
	d.enqueue(path)
	return "quarantined " + path, false
}

// emit writes the incident to the local report and hands it to the forwarder.
// The local write comes first and is what the daemon's own record depends on;
// the forward is an offer to a bounded queue that cannot fail or block, so a
// SIEM can be unreachable for a week without the host noticing.
func (d *defender) emit(inc correlate.Incident, actions []string) {
	var w bytes.Buffer
	d.format(&w, inc, actions)
	d.write(w.Bytes())

	if d.sink != nil || d.collectorSink != nil || d.pqSink != nil {
		ev := forward.OCSFIncidentWithActions(inc, actions, d.product, time.Now())
		if d.sink != nil {
			d.sink.Offer(ev)
		}
		if d.collectorSink != nil {
			d.collectorSink.Offer(ev)
		}
		if d.pqSink != nil {
			d.pqSink.Offer(ev)
		}
	}
}

// write hands a finished report to the output. While the daemon runs it never
// blocks: a consumer that stops reading must not stop the responses, the SIEM or
// the shutdown waiting behind it, so the oldest waiting report is dropped instead,
// and said to have been on stderr, which is a different consumer.
func (d *defender) write(line []byte) {
	if d.lines == nil {
		d.outMu.Lock()
		defer d.outMu.Unlock()
		_, _ = d.out.Write(line)
		return
	}
	for {
		select {
		case d.lines <- line:
			return
		default:
		}
		select {
		case <-d.lines:
			if d.unwritten.Add(1) == 1 {
				d.warn("[WARN] output is not being read: dropping the oldest reports to keep the defence running")
			}
		default:
		}
	}
}

func (d *defender) format(w io.Writer, inc correlate.Incident, actions []string) {
	if d.json {
		_ = json.NewEncoder(w).Encode(correlate.IncidentRecord{ // audit:ok w is an in-memory bytes.Buffer whose Write never fails
			Time:     time.Now().UTC().Format(time.RFC3339),
			Incident: inc,
			Actions:  actions,
		})
		return
	}
	state := "ALERT"
	if inc.Confirmed {
		state = "CONFIRMED"
	}
	layers := make([]string, len(inc.Layers))
	for i, l := range inc.Layers {
		layers[i] = string(l)
	}
	fmt.Fprintf(w, "\n [!] %s incident %s  score %d  layers: %s\n", state, inc.ID, inc.Score, strings.Join(layers, ", "))
	fmt.Fprintf(w, "     why    : %s\n", report.TermSafe(inc.Why))
	for _, f := range inc.Files {
		fmt.Fprintf(w, "     file   : %s\n", report.TermSafe(f))
	}
	if len(inc.PIDs) > 0 {
		fmt.Fprintf(w, "     pids   : %v\n", inc.PIDs)
	}
	for _, peer := range inc.Peers {
		fmt.Fprintf(w, "     peer   : %s\n", report.TermSafe(peer))
	}
	if len(inc.Hosts) > 0 {
		fmt.Fprintf(w, "     hosts  : %s\n", report.TermSafe(strings.Join(inc.Hosts, ", ")))
	}
	if len(inc.Techniques) > 0 {
		fmt.Fprintf(w, "     attack : %s\n", strings.Join(inc.Techniques, ", "))
	}
	for _, s := range inc.Signals {
		fmt.Fprintf(w, "     [%s] %s %d: %s\n", s.Layer, report.TermSafe(s.Class), s.Score, report.TermSafe(truncStr(s.Detail, 160)))
	}
	for _, a := range actions {
		fmt.Fprintf(w, "     action : %s\n", report.TermSafe(a))
	}
}

// armedActions names the responses that are switched on, for the warning a
// fixture root deserves. It returns "" when nothing would act.
func armedActions(action procscan.Action, quarantine, netblock, blockExe bool) string {
	var on []string
	if action != "" {
		on = append(on, "--respond "+string(action))
	}
	if quarantine {
		on = append(on, "--quarantine")
	}
	if netblock {
		on = append(on, "--netblock")
	}
	if blockExe {
		on = append(on, "--block-exe")
	}
	return strings.Join(on, ", ")
}

// blockTTLValue translates the flag's meaning into the package's: on the
// command line 0 means "no expiry", which is a thing an operator has to ask for
// explicitly, while the package reserves 0 for its own default.
func blockTTLValue(d time.Duration) time.Duration {
	if d == 0 {
		return -1
	}
	return d
}

func blockDuration(b *netblock.Blocker) string {
	if b.TTL() <= 0 {
		return "until removed"
	}
	return b.TTL().String()
}

// applyConfigDefaults lets the configuration file change a setting the operator
// did not type. Precedence is built-in default, then the file, then the command
// line: a flag that was given always wins, because it is the more recent and
// more specific statement of intent.
//
// When freeze is set (the file's digest drifted from the signed baseline —
// see configDrifted), no response-affecting key from the file is applied at
// all: respond, quarantine, block-exe, netblock, report-only, feed,
// quarantine-store and exclude all keep their last-good/default values, and
// the drift is raised as a tamper incident by the caller. That mirrors the
// feed layer's freeze: running on the baselined posture, loudly, beats
// running on an attacker's edit to the one file that decides what the agent
// may do. Explicit command-line flags still apply — they are the operator
// at a terminal, not the file.
func applyConfigDefaults(cfg trust.Config, given map[string]bool, respond *string, quarantine, blockExe, netblock, reportOnly *bool, feed *string, store *string, exclude *[]string, freeze bool) {
	if freeze {
		return
	}
	if cfg.Respond != "" && !given["respond"] {
		*respond = cfg.Respond
	}
	if cfg.Quarantine != nil && !given["quarantine"] {
		*quarantine = *cfg.Quarantine
	}
	if cfg.BlockExe != nil && !given["block-exe"] {
		*blockExe = *cfg.BlockExe
	}
	if cfg.Netblock != nil && !given["netblock"] {
		*netblock = *cfg.Netblock
	}
	if cfg.ReportOnly != nil && !given["report-only"] {
		*reportOnly = *cfg.ReportOnly
	}
	if cfg.QuarantineStore != "" && !given["quarantine-store"] {
		*store = cfg.QuarantineStore
	}
	// No flag overrides this, on purpose: the command line can name a watch root,
	// but what the agent does not look at comes from the file that is signed.
	if len(cfg.ExcludePaths) > 0 {
		*exclude = append(*exclude, cfg.ExcludePaths...)
	}
	if cfg.Feed != "" && !given["feed"] {
		*feed = cfg.Feed
	}
}

// applyReportOnly collapses the whole response surface to nothing, so an
// operator who wants to watch first has one switch to find rather than four
// actions to remember to negate. It also normalises "none" (case-insensitively
// and ignoring whitespace) into the empty action the responder understands.
func applyReportOnly(reportOnly bool, respond *string, quarantine, blockExe, netblock *bool) {
	if reportOnly {
		*respond, *quarantine, *blockExe, *netblock = "none", false, false, false
	}
	*respond = strings.ToLower(strings.TrimSpace(*respond))
	if *respond == "none" {
		*respond = ""
	}
}

// kernelGuardAvailable reports whether the cau-kernel binary this build would
// call is actually on the host.
//
// --block-exe defaults on, and most hosts do not have the kernel guard
// installed. Failing the start would make the common case a broken one, and
// leaving it armed would mean every confirmed file produced a failed block and
// a misleading action line. So the capability is checked once, reported once,
// and the rest of the defence runs.
// It shares resolveKernelBin's trusted resolution (in cmd_ps.go, which
// already imports os/exec): asking whether a program exists must not claim
// availability for a PATH plant the executor would refuse to run.
func kernelGuardAvailable(bin string) bool {
	if bin == "" {
		return false
	}
	// Same trusted resolution as execution (sibling of this executable, then
	// trusted directories — never a caller-writable PATH): availability must
	// not be claimed for a plantable lookalike.
	_, err := resolveKernelBin(bin)
	return err == nil
}

// defendForward is the forwarder's configuration as the flags give it.
type defendForward struct {
	url, user, passwordEnv, ca string
	insecure                   bool
	timeout                    time.Duration
	queue                      int
	// certPins additionally require the manager's public key to match, so a
	// certificate from any CA the host trusts is not enough to receive these
	// incidents.
	certPins []string
}

// redactedURL renders a configured forwarder URL for logs with any userinfo
// password stripped, so a credential embedded in the address never reaches
// the daemon log.
func redactedURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	return u.Redacted()
}

// defendForwardGrace bounds how long shutdown waits for queued incidents to
// reach the SIEM. It is well inside the unit's TimeoutStopSec, so a hung
// manager delays the stop rather than causing systemd to SIGKILL the daemon
// before its own shutdown correlation has run.
const defendForwardGrace = 20 * time.Second

// startForward builds the SIEM sink, if one is configured, and returns the
// function that flushes and stops it.
//
// A forwarder the operator asked for and that cannot possibly work is a startup
// error, not a warning. The alternative is the failure this whole daemon is
// built to avoid: a process that looks healthy, logs nothing unusual, and
// delivers nothing to the place someone is watching.
func (d *defender) startForward(o defendForward, status func(string, ...interface{})) (func(), error) {
	noop := func() {}
	if strings.TrimSpace(o.url) == "" {
		return noop, nil
	}
	password := os.Getenv(o.passwordEnv)
	if password == "" {
		return nil, fmt.Errorf("--wazuh-url is set but $%s is empty: set --wazuh-password-env to the variable holding the API password", o.passwordEnv)
	}
	client, err := wazuh.New(wazuh.Options{
		URL: o.url, User: o.user, Password: password,
		CAFile: o.ca, Insecure: o.insecure, Timeout: o.timeout,
		CertPins: o.certPins,
		ObservePin: func(pin string) {
			status("[WARN] the SIEM presented public key %s, which matches no configured pin; if that is really your manager, set siem-cert-pin to it and re-record the baseline", pin)
		},
	})
	if err != nil {
		return nil, fmt.Errorf("wazuh forwarder: %w", err)
	}
	host, _ := os.Hostname() // audit:ok best-effort host metadata for OCSF product envelope; empty string is handled downstream
	d.product = forward.DefaultProduct(host)
	d.sink = forward.NewSink(forward.WazuhSender{Client: client}, forward.SinkOptions{
		Queue:   o.queue,
		Batch:   forward.WazuhBatch,
		Timeout: 2 * o.timeout,
		Warn:    status,
	})
	d.sink.Start()
	status("[*] forwarding incidents to %s as OCSF %s Detection Findings (queue %d)", redactedURL(o.url), report.OCSFVersion, o.queue)
	// Pinning where incidents go says nothing about who answers at that
	// address. TLS verification is the half that does, so turning it off
	// reopens the redirect the pin was meant to close — this time on the
	// network rather than on disk.
	if o.insecure {
		status("[WARN] TLS verification is off for %s: the pinned address no longer guarantees who receives these incidents", redactedURL(o.url))
		d.weakness(weakSIEMInsecureTLS, o.url,
			"incidents are forwarded to "+redactedURL(o.url)+" without verifying its TLS certificate, so anything that can answer at that address receives them")
	}
	return func() {
		st := d.sink.Close(defendForwardGrace)
		status("[*] forward: %d offered, %d delivered, %d dropped, %d failed", st.Offered, st.Delivered, st.Dropped, st.Failed)
	}, nil
}

type defendCollectorSink struct {
	url, format, index, authEnv, ca string
	insecure                        bool
	timeout                         time.Duration
	queue                           int
	certPins                        []string
}

func (d *defender) startCollectorSink(o defendCollectorSink, status func(string, ...interface{})) (func(), error) {
	noop := func() {}
	if strings.TrimSpace(o.url) == "" {
		return noop, nil
	}
	fmtName := strings.TrimSpace(o.format)
	if fmtName == "" {
		fmtName = "ecs"
	}
	auth := ""
	if o.authEnv != "" {
		auth = os.Getenv(o.authEnv)
	}
	host, _ := os.Hostname() // audit:ok best-effort hostname for SIEM events
	if d.product.Name == "" {
		d.product = forward.DefaultProduct(host)
	}
	sender, err := collector.NewSender(collector.Options{
		URL:           o.url,
		Format:        fmtName,
		BulkIndex:     o.index,
		Authorization: auth,
		CAFile:        o.ca,
		Insecure:      o.insecure,
		Timeout:       o.timeout,
		CertPins:      o.certPins,
	}, report.WithHostname(host))
	if err != nil {
		return nil, fmt.Errorf("sink forwarder: %w", err)
	}
	sender.Warn = status
	d.collectorSink = forward.NewSink(sender, forward.SinkOptions{
		Queue:   o.queue,
		Batch:   32,
		Timeout: sender.Client().Budget(),
		Warn:    status,
	})
	d.collectorSink.Start()
	status("[*] forwarding incidents to %s as %s (queue %d)", redactedURL(o.url), fmtName, o.queue)
	if sender.Client().Cleartext() || o.insecure {
		status("[WARN] sink transport to %s is cleartext or TLS-unverified", redactedURL(o.url))
	}
	return func() {
		st := d.collectorSink.Close(defendForwardGrace)
		status("[*] sink forward: %d offered, %d delivered, %d dropped, %d failed", st.Offered, st.Delivered, st.Dropped, st.Failed)
	}, nil
}

type defendPQICMP struct {
	targets     string
	pubKey      string
	channels    int
	transport   string
	tokenEnv    string
	cfIDEnv     string
	cfSecretEnv string
	queue       int
}

func (d *defender) startPQICMPForward(o defendPQICMP, status func(string, ...interface{})) (func(), error) {
	noop := func() {}
	if strings.TrimSpace(o.targets) == "" {
		return noop, nil
	}
	if strings.TrimSpace(o.pubKey) == "" {
		return nil, fmt.Errorf("--pq-icmp-target is set but --pq-icmp-pubkey is empty")
	}
	pub, err := pqicmp.LoadPublicKeyFile(o.pubKey)
	if err != nil {
		return nil, fmt.Errorf("pq-icmp public key: %w", err)
	}
	tr, err := openPQICMPTransport(o.transport, "", os.Getenv(o.tokenEnv), os.Getenv(o.cfIDEnv), os.Getenv(o.cfSecretEnv))
	if err != nil {
		return nil, fmt.Errorf("pq-icmp transport: %w", err)
	}
	sender, err := pqicmp.NewSender(pqicmp.SenderOptions{
		Targets:   splitTargets(o.targets),
		Recipient: pub,
		Channels:  o.channels,
		Transport: tr,
	})
	if err != nil {
		_ = tr.Close()
		return nil, fmt.Errorf("pq-icmp sender: %w", err)
	}
	if d.product.Name == "" {
		host, _ := os.Hostname() // audit:ok best-effort host metadata for OCSF product envelope; empty string is handled downstream
		d.product = forward.DefaultProduct(host)
	}
	d.pqSink = forward.NewSink(sender, forward.SinkOptions{
		Queue:   o.queue,
		Batch:   1,
		Timeout: 10 * time.Second,
		Warn:    status,
	})
	d.pqSink.Start()
	status("[*] forwarding incidents over post-quantum multi-channel ICMP (%s, %d channels, QUIC 3+1 FEC) -> %s",
		pqicmp.CipherSuite, o.channels, o.targets)
	return func() {
		st := d.pqSink.Close(defendForwardGrace)
		_ = sender.Close()
		status("[*] pq-icmp forward: %d offered, %d delivered, %d dropped, %d failed", st.Offered, st.Delivered, st.Dropped, st.Failed)
	}, nil
}
