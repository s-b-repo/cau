package main

import (
	"crypto/ed25519"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/s-b-repo/cau/internal/correlate"
	"github.com/s-b-repo/cau/internal/intel"
	"github.com/s-b-repo/cau/internal/report"
	"github.com/s-b-repo/cau/internal/resources"
	"github.com/s-b-repo/cau/internal/selftest"
	"github.com/s-b-repo/cau/internal/trust"
	"github.com/s-b-repo/cau/scanner"
	"github.com/s-b-repo/cau/scanner/static"
)

// selftestLayer checks that the detection content on disk still matches the
// recorded baseline. An attacker who gutted the signature DB or neutered a YARA
// rule while the daemon is running is the T1562.001 move this catches, so the
// alert it emits is high-confidence even though nothing else corroborates it:
// the defender is attesting to its own integrity. A missing manifest disables
// the layer rather than crashing the daemon.
func (d *defender) selftestLayer() {
	d.recheckTrust()
	if d.selftestManifest == "" {
		return
	}
	baseline, err := selftest.ReadManifest(d.selftestManifest)
	if err != nil {
		d.publish(viewSelftest, []correlate.Signal{{
			Layer: correlate.LayerSelf, Class: "defend.selftest.manifest-unreadable", Score: 7,
			Technique: "T1562.001",
			Detail:    "selftest baseline " + d.selftestManifest + " could not be read: " + report.TermSafe(err.Error()),
			Live:      true,
		}})
		return
	}
	var out []correlate.Signal
	if d.selftestPubKey.set {
		if err := baseline.VerifyPathSignature(d.selftestPubKey.key); err != nil {
			out = append(out, correlate.Signal{
				Layer: correlate.LayerSelf, Class: "defend.selftest.bad-signature", Score: 10,
				Technique: "T1562.001",
				Detail:    "selftest manifest signature did not verify against the pinned key: " + report.TermSafe(err.Error()),
				Live:      true,
			})
			d.publish(viewSelftest, out)
			return
		}
	}
	drift, err := selftest.Verify(baseline)
	if err != nil {
		d.publish(viewSelftest, []correlate.Signal{{
			Layer: correlate.LayerSelf, Class: "defend.selftest.verify-failed", Score: 7,
			Technique: "T1562.001",
			Detail:    "selftest verification failed: " + report.TermSafe(err.Error()),
			Live:      true,
		}})
		return
	}
	for _, dr := range drift {
		out = append(out, correlate.Signal{
			Layer: correlate.LayerSelf, Class: "defend.selftest.drift." + dr.Name, Score: 10,
			Technique: "T1562.001",
			Detail:    "a resource the agent trusts was changed: " + dr.Name + ": " + dr.Reason,
			Live:      true,
		})
	}
	d.publish(viewSelftest, out)
}

// recheckTrust retries a broken chain of trust. The daemon keeps running through
// one, so this is how it comes back: repairing the key or the baseline takes
// effect on the next cycle, without a restart that would be a window with no EDR.
func (d *defender) recheckTrust() {
	if d.selftestKeyErr == nil && d.guard.Fault() == nil {
		return
	}
	// The key is read again even if the last read worked: a valid key that did
	// not sign this baseline is a fault too, and the repair for it is a new key.
	key, err := defendPubkey(d.selftestKeyFile)
	d.selftestKeyErr = err
	if err != nil {
		d.distrust(err)
		return
	}
	d.selftestPubKey = key
	if err := d.guard.Recover(key.key); err != nil {
		d.distrust(err)
		return
	}
	d.clearTamper(tamperIntegrity)
	d.warn("[*] the integrity baseline can be checked again: %s", integrityState(d.guard))
	d.wakeFeed.fire()
}

// distrust raises the integrity fault. A new reason is news, so a repair that
// only moved the problem is said again.
func (d *defender) distrust(fault error) {
	d.tamper(tamperIntegrity, fault.Error(),
		"the integrity baseline cannot be checked, so nothing the agent reads is verified against it: "+fault.Error())
}

// feedLayer re-reads the threat feed from disk, so a `cau feed update` lands
// without a restart.
//
// That hot reload is also the cheapest way to blind this agent: the feed is a
// plain text file, and replacing it with an empty one would silence every
// intel-based verdict within the reload interval, without touching a rule or
// restarting anything. So nothing on disk is believed until it is checked, both
// for how it sits there and against the signed baseline.
//
// A feed that fails either check is refused and the last good one stays in
// place. It is deliberately not treated as a reason to stop: an attacker who
// can corrupt one file should not be able to turn the intel layer off, only to
// freeze it at its last trustworthy state, loudly.
func (d *defender) feedLayer() {
	if d.feedPath == "" {
		return
	}
	// With no baseline to believe, a feed already in use stays frozen. With none
	// loaded this is startup, and freezing would mean no intel at all: an
	// unverified feed still detects where an absent one does not, and the
	// integrity alert already says it is unverified.
	if d.guard.Fault() != nil && d.feed.Load() != nil {
		return
	}
	// Re-read the baseline first, so an operator who updated the feed and then
	// re-recorded is believed without a restart.
	if err := d.guard.Refresh(); err != nil {
		d.tamper(tamperFeed, "baseline-unreadable",
			"the integrity baseline could not be re-read, so the feed was not reloaded: "+err.Error())
		return
	}
	reason, err := d.guard.VerifyFile(selftestResFeed, d.feedPath)
	if err != nil {
		// Being unable to compute the digest is not a clean bill of health. The
		// feed stays as it was and this is said once, as evidence, rather than
		// only on stderr where nothing correlates it.
		d.tamper(tamperFeed, "unverifiable:"+err.Error(),
			"the threat-intel feed "+d.feedPath+" could not be verified, so it was not loaded: "+err.Error())
		return
	}
	if reason != "" {
		d.tamper(tamperFeed, reason,
			"threat-intel feed "+d.feedPath+" is not the one that was baselined, so it was not loaded: "+reason)
		return
	}
	f, ok, err := intel.Load(d.feedPath)
	if err != nil {
		d.warn("[WARN] feed reload %s: %s", d.feedPath, report.TermSafe(err.Error()))
		return
	}
	if !ok {
		return
	}
	// An empty feed replacing a populated one is how the intel layer goes quiet,
	// and on a host with no baseline the digest check is not there to catch it.
	// `cau scan` has always refused a zero-indicator feed for the same reason;
	// the daemon now agrees with it rather than silently taking the emptier one.
	if f.Count() == 0 {
		if prev := d.feed.Load(); prev != nil && prev.Count() > 0 {
			d.tamper(tamperFeed, "emptied",
				"threat-intel feed "+d.feedPath+" now holds no indicators, so the previous one is still in use")
			return
		}
		return
	}
	d.clearTamper(tamperFeed)
	d.feed.Store(f)
}

func (d *defender) raiseSelfState(class, reason, detail string, score int, live bool) {
	sig := correlate.Signal{
		Layer: correlate.LayerSelf, Class: class, Score: score,
		Technique: "T1562.001", Detail: report.TermSafe(detail), Live: live,
	}
	d.mu.Lock()
	if d.tamperMemo[class] == reason {
		d.mu.Unlock()
		return
	}
	d.tamperMemo[class] = reason
	// This incident's fingerprint is the same for every raise of this class, so
	// the join's once-only memory has to be cleared or the new reason never
	// reaches anybody.
	d.unraise(tamperFingerprint(sig))
	d.events = append(d.events, sig)
	d.mu.Unlock()
	d.wakeCorrelate.fire()
}

// tamper raises evidence that something the agent depends on was changed under
// it. It is live, scores at the top, and names T1562.001: unlike a score from a
// detector, a resource that no longer matches its signed baseline is a fact
// about this host, so it confirms on its own and does not wait for a second
// layer to agree.
func (d *defender) tamper(class, reason, detail string) {
	d.raiseSelfState(class, reason, detail, 10, true)
}

// weakness reports that a guarantee the operator probably believes they have is
// not actually in force — a signing key left on the host, TLS verification
// turned off, a pinned address overridden from the environment.
func (d *defender) weakness(class, reason, detail string) {
	d.raiseSelfState(class, reason, detail, 5, false)
}

// clearTamper forgets a resource whose checks now pass, so that if it is
// tampered with again the alert is raised again rather than suppressed as
// something already reported hours ago.
func (d *defender) clearTamper(class string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, had := d.tamperMemo[class]; !had {
		return
	}
	delete(d.tamperMemo, class)
	d.unraise(tamperFingerprint(correlate.Signal{
		Layer: correlate.LayerSelf, Class: class, Score: 10,
		Technique: "T1562.001", Live: true,
	}))
}

// tamperFingerprint is the join's identity for a tamper signal. Detail is not
// part of it, which is exactly why the state tracking above is needed.
func tamperFingerprint(sig correlate.Signal) string {
	incs := correlate.Build([]correlate.Signal{sig})
	if len(incs) == 0 {
		return ""
	}
	return incs[0].Fingerprint()
}

// withoutPath removes drop from paths, used to drop the pinned public key path
// from the signing-key-nearby check.
func withoutPath(paths []string, drop string) []string {
	if drop == "" || len(paths) == 0 {
		return paths
	}
	kept := make([]string, 0, len(paths))
	for _, p := range paths {
		if p == drop {
			continue
		}
		kept = append(kept, p)
	}
	return kept
}

// discoverCanaryManifest looks in standard locations for a canary manifest left
// by `cau canary plant`, so a plain `cau defend` picks it up. A missing file
// returns "": the canary layer tolerates that.
func discoverCanaryManifest(status func(string, ...interface{})) string {
	candidates := []string{
		os.Getenv("CAU_CANARY_MANIFEST"),
		"/var/lib/cau/canary.json",
		"/etc/cau/canary.json",
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates, filepath.Join(home, ".cau", "canary.json"))
	}
	for _, p := range candidates {
		if p == "" {
			continue
		}
		if _, err := os.Stat(p); err == nil {
			status("[*] canary manifest discovered: %s", p)
			return p
		}
	}
	return ""
}

// kernelEventPaths are the places the cau-kernel guard's event log is looked
// for.
//
// The first one is where the guard's shipped systemd unit writes it
// (`cau-kernel enforce netshell --log /run/cau/kernel-events.jsonl`). A path
// the daemon does not look at is a log nobody reads, so the unit's path and
// the daemon's list are one thing and are pinned by a test.
var kernelEventPaths = []string{
	"/run/cau/kernel-events.jsonl",
	"/var/log/cau-kernel/events.jsonl",
	"/var/lib/cau-kernel/events.jsonl",
}

// discoverKernelEvents looks in standard locations for the cau-kernel exec-guard
// event log, so the kernel layer joins the daemon without extra flags on a host
// where cau-kernel is installed.
func discoverKernelEvents(status func(string, ...interface{})) string {
	candidates := append([]string{os.Getenv("CAU_KERNEL_EVENTS")}, kernelEventPaths...)
	for _, p := range candidates {
		if p == "" {
			continue
		}
		if _, err := os.Stat(p); err == nil {
			status("[*] kernel event log discovered: %s", p)
			return p
		}
	}
	return ""
}

// discoverSelftestManifest resolves the baseline manifest the same way
// `cau selftest` does: integrity.json next to the signature DB. Nothing there
// (an install without `cau selftest --record`) returns "": the selftest layer
// is a no-op in that case rather than noisy.
func discoverSelftestManifest(dbFlag string) string {
	dbPath, _ := findResource(dbFlag, envSignatures, relSignatures)
	if dbPath == "" {
		return ""
	}
	p := filepath.Join(filepath.Dir(dbPath), "integrity.json")
	if _, err := os.Stat(p); err != nil { // audit:ok missing optional selftest manifest disables the layer quietly
		return ""
	}
	return p
}

// integrityState says in one word how much the integrity checks are worth on
// this host, because "verified" and "nothing recorded" are very different
// things to be reading in a log a week later.
func integrityState(g *trust.Guard) string {
	switch {
	case g.Fault() != nil:
		return "UNVERIFIED"
	case g.Signed():
		return "signed+verified"
	case g.Loaded():
		return "baselined (unsigned)"
	default:
		return "none"
	}
}

// envSIEM configures the SIEM address from the environment, which is what a
// container or a systemd EnvironmentFile can set alongside the password.
const envSIEM = "CAU_SIEM"

// configDrifted reports whether the loaded configuration drifted from the
// signed baseline, in which case its response-affecting keys must not be
// applied (see applyConfigDefaults). First run and no-baseline hosts are
// not drifted: with nothing recorded there is nothing to drift from, and
// the file is applied and baselined as today. A baseline that should check
// the file but cannot (faulted guard, unreadable key, unverifiable digest)
// counts as drifted — freezing on the defaults is the feed layer's answer
// to the same state.
func configDrifted(cfg trust.Config, manifestPath string, pub ed25519.PublicKey, keyErr error) (bool, string) {
	if cfg.Path == "" || manifestPath == "" {
		return false, ""
	}
	if keyErr != nil {
		return true, "the integrity baseline cannot be checked (pinned key unusable: " + keyErr.Error() + "), so the configuration was not believed"
	}
	guard, err := trust.NewGuard(manifestPath, pub)
	if err != nil {
		return true, "the integrity baseline cannot be checked (" + err.Error() + "), so the configuration was not believed"
	}
	if !guard.Loaded() || !guard.Covers(selftestResConfig) {
		return false, ""
	}
	reason, err := guard.VerifyFile(selftestResConfig, cfg.Path)
	if err != nil {
		return true, "the configuration could not be verified against the baseline (" + err.Error() + "), so it was not believed"
	}
	if reason != "" {
		return true, "the configuration " + cfg.Path + " does not match the signed baseline (" + reason + "), so its response settings were not applied"
	}
	return false, ""
}

// resolveSIEM decides where incidents are forwarded, and declines to be
// redirected by an edit to a file.
func (d *defender) resolveSIEM(flagVal string, flagGiven bool, cfg trust.Config, status func(string, ...interface{})) string {
	if override := d.overrideSIEM(flagVal, flagGiven); override != "" {
		if pinned, ok := d.guard.Pin(selftest.PinSIEM); ok && strings.TrimSpace(pinned) != override {
			status("[WARN] the SIEM address was overridden to %q, setting aside the baselined %s", override, pinned)
			d.weakness(weakSIEMOverridden, override,
				"the baselined SIEM address "+pinned+" was overridden to "+override+
					" from the command line or the environment, which the integrity baseline cannot cover")
		}
		return override
	}
	onDisk := strings.TrimSpace(cfg.SIEM)
	pinned, hasPin := d.guard.Pin(selftest.PinSIEM)
	pinned = strings.TrimSpace(pinned)
	if !hasPin || pinned == onDisk {
		return onDisk
	}
	switch {
	case onDisk == "":
		d.tamper(tamperSIEMRemoved, "removed",
			"the SIEM address was removed from "+cfgOrigin(cfg)+", which would stop incidents being forwarded; the baselined address "+pinned+" is being used instead")
	default:
		d.tamper(tamperSIEMRedirected, onDisk,
			"the SIEM address in "+cfgOrigin(cfg)+" was changed to "+onDisk+", which would send incidents somewhere other than the baselined "+pinned+"; the baselined address is being used instead")
	}
	status("[WARN] configured SIEM address does not match the signed baseline: using the baselined %s, not %q", pinned, onDisk)
	return pinned
}

// resolveCertPins decides which public-key pins the forwarder enforces, and
// prefers the signed ones over what is on disk now.
func (d *defender) resolveCertPins(cfg trust.Config, status func(string, ...interface{})) []string {
	onDisk := strings.Join(cfg.SIEMCertPins, ",")
	pinned, hasPin := d.guard.Pin(selftest.PinSIEMCert)
	pinned = strings.TrimSpace(pinned)
	if !hasPin || pinned == onDisk {
		return cfg.SIEMCertPins
	}
	if onDisk == "" {
		d.tamper(tamperSIEMCertRemoved, "removed",
			"the SIEM certificate pin was removed from "+cfgOrigin(cfg)+", which would let any certificate the host trusts receive incidents; the baselined pin is being used instead")
	} else {
		d.tamper(tamperSIEMCertChanged, onDisk,
			"the SIEM certificate pin in "+cfgOrigin(cfg)+" was changed, which would let a different server receive incidents; the baselined pin is being used instead")
	}
	status("[WARN] the configured SIEM certificate pin does not match the signed baseline: using the baselined pin")
	return strings.Split(pinned, ",")
}

// overrideSIEM returns the address given outside any file, or "" if none was.
func (d *defender) overrideSIEM(flagVal string, flagGiven bool) string {
	if flagGiven && strings.TrimSpace(flagVal) != "" {
		return strings.TrimSpace(flagVal)
	}
	return strings.TrimSpace(os.Getenv(envSIEM))
}

// cfgOrigin names the configuration file for a message, including the case
// where it was deleted entirely.
func cfgOrigin(cfg trust.Config) string {
	if cfg.Path == "" {
		return "the agent configuration (" + trust.DefaultConfigPath + ", now absent)"
	}
	return cfg.Path
}

// defendEngine builds the same engine `cau scan` runs by default. YARA and hash
// content are optional here: a host with neither still has the other layers.
//
// A resource that cannot be loaded is a startFault and not an error: the layers
// that do not need it keep running, and the ones that do are in the state they
// are in on a host that never had it.
func defendEngine(rules, db, fuzzyPath string, status func(string, ...interface{})) (*scanner.Engine, func(), []startFault, []string) {
	e := scanner.NewDefaultEngine()
	// Keep resident scanning bounded to the defender's worker pool rather than
	// fanning out 14+ goroutines per file across every core on the host.
	e.SerialDetectors = true
	closer := func() {}
	var faults []startFault
	var loaded []string
	unusable := func(class, what string, err error) {
		status("[TAMPER] running without the %s: %s", what, report.TermSafe(err.Error()))
		faults = append(faults, startFault{tamperContent + class, err.Error(),
			"the " + what + " could not be loaded, so the agent is running without it: " + err.Error()})
	}
	if p, _ := findResource(db, envSignatures, relSignatures); p != "" {
		if sigs, err := scanner.LoadSignatures(p); err != nil {
			unusable("signatures", "signature database", err)
		} else {
			e.DB = sigs
			loaded = append(loaded, p)
		}
	}
	if p, _ := findResource(rules, envRules, relRules); p != "" {
		if ys, _, err := scanner.LoadYaraRules(p); err != nil {
			unusable("rules", "YARA rules", err)
		} else {
			e.Yara = ys
			closer = func() { _ = ys.Close() }
			if ruleFiles, rerr := resources.RuleFiles(p); rerr == nil {
				loaded = append(loaded, ruleFiles...)
			} else {
				loaded = append(loaded, p)
			}
		}
	} else {
		status("[WARN] no YARA rules found: known-bad content will not be identified")
	}
	if p, _ := findResource(fuzzyPath, envFuzzy, relFuzzy); p != "" {
		if fz, err := static.LoadFuzzyDB(p); err != nil {
			unusable("fuzzy", "fuzzy database", err)
		} else {
			e.FuzzyDB = fz
			loaded = append(loaded, p)
		}
	}
	// The daemon only uses fuzzy digests for FuzzyDB lookups (fileSignal never
	// emits raw TLSH/ssdeep), so skip expensive fuzzy hashing when the DB is
	// absent or empty.
	if e.FuzzyDB == nil || e.FuzzyDB.Count() == 0 {
		e.StaticNoFuzzy = true
	}
	return e, closer, faults, loaded
}

// contentDrift compares the detection content on disk with the digest this
// build shipped with. A mismatch means the installed rules or signatures are
// not the ones in the release — every file intact, per the selftest baseline,
// and still one revision behind: a coverage loss that looks healthy. It
// returns "" when there is nothing to compare or nothing wrong.
func contentDrift(loaded []string) string {
	if contentDigest == "" || len(loaded) == 0 {
		return ""
	}
	have, err := resources.ContentDigest(loaded)
	if err != nil { // audit:ok freshness check is advisory; unreadable content is already reported by defendEngine/selftest
		return ""
	}
	if have == contentDigest {
		return ""
	}
	return fmt.Sprintf("installed detection content digest %s, this build shipped %s: the rules or signatures on disk are not the ones this binary was built with (upgrade the content or rebuild)",
		have[:min(16, len(have))], contentDigest[:min(16, len(contentDigest))])
}

// defendPubkey is resolveSelftestPubkey for a daemon, with one more question:
// who can replace this file? A key is only worth checking against if the host's
// other users cannot swap it, and with it the baseline it vouches for. So it has
// to sit as safely as what it protects, and a key that does not is reported the
// same way as one that cannot be read, not believed. That also rules out a pipe:
// this path is re-read on every retry, and $CAU_SELFTEST_PUBKEY is the way to
// supply a key with no file.
func defendPubkey(file string) (selftestKey, error) {
	if file != "" {
		if err := trust.CheckFile(file); err != nil {
			return selftestKey{}, fmt.Errorf("the pinned public key cannot be relied on: %w", err)
		}
	}
	return resolveSelftestPubkey(file)
}
