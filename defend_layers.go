package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/s-b-repo/cau/internal/behavior"
	"github.com/s-b-repo/cau/internal/canary"
	"github.com/s-b-repo/cau/internal/correlate"
	"github.com/s-b-repo/cau/internal/netscan"
	"github.com/s-b-repo/cau/internal/parallel"
	"github.com/s-b-repo/cau/internal/persist"
	"github.com/s-b-repo/cau/internal/procscan"
	"github.com/s-b-repo/cau/internal/provenance"
	"github.com/s-b-repo/cau/internal/report"
)

func (d *defender) wakeHostLayers() {
	d.wakeProcess.fire()
	d.wakePersistence.fire()
	d.wakeNetwork.fire()
	d.wakeCanary.fire()
	d.wakeBehavior.fire()
}

// publish replaces a layer's view of the host.
func (d *defender) publish(id layerID, signals []correlate.Signal) {
	d.mu.Lock()
	d.views[id] = signals
	d.mu.Unlock()
	d.wakeCorrelate.fire()
}

// now is the clock, which a test replaces.
func (d *defender) now() time.Time {
	if d.clock != nil {
		return d.clock()
	}
	return time.Now()
}

func trimDeleted(p string) string { return netscan.TrimDeleted(p) }

type procExeRef struct {
	pid    int
	exe    string
	native bool // true when procscan/netscan came from a non-/proc native source
}

// scanRunningExecutables resolves each linkable process executable (reading
// through /proc/<pid>/exe on Linux so deleted or memfd binaries are still read),
// registers the active set for layer id, and scans them all before publishing.
func (d *defender) scanRunningExecutables(id layerID, refs []procExeRef) {
	var names, reads []string
	seen := make(map[string]bool, len(refs))
	for _, r := range refs {
		exe := trimDeleted(r.exe)
		if !correlate.Linkable(exe) || seen[exe] {
			continue
		}
		seen[exe] = true
		names = append(names, exe)
		if r.pid > 0 && !r.native {
			reads = append(reads, filepath.Join(d.procRoot, fmt.Sprint(r.pid), "exe"))
		} else {
			reads = append(reads, exe)
		}
	}
	d.keepRunning(id, names) // before the scans, or another layer's pass could drop what they record
	d.scanAll(names, reads)
}

func procEvidenceLayer(class string) correlate.Layer {
	switch class {
	case "procscan.masquerade.kthread", "procscan.masquerade.name-location", "procscan.masquerade.exe-name-mismatch":
		return correlate.Layer("process:masquerade")
	case "procscan.hook.ld-preload", "procscan.hook.ld-audit", "procscan.hook.injected-library", "procscan.hook.memfd-library":
		return correlate.Layer("process:hook")
	case "procscan.inject.credential-target", "procscan.lineage.parent-younger-than-child":
		return correlate.Layer("process:inject")
	default:
		// Keep fileless.deleted and masquerade.fileless-name on LayerProcess so
		// package upgrades never self-confirm as two independent layers.
		return ""
	}
}

func (d *defender) processSignals(res *procscan.Result) []correlate.Signal {
	allProcs := make([]procscan.Process, 0, len(res.Flagged)+len(res.Observations))
	allProcs = append(allProcs, res.Flagged...)
	allProcs = append(allProcs, res.Observations...)

	refs := make([]procExeRef, 0, len(allProcs))
	var payloads []string
	seenPayload := make(map[string]bool)
	for _, p := range allProcs {
		refs = append(refs, procExeRef{pid: p.PID, exe: p.Exe, native: res.Source != ""})
		for _, pf := range p.PayloadFiles {
			if correlate.Linkable(pf) && !seenPayload[pf] {
				seenPayload[pf] = true
				payloads = append(payloads, pf)
			}
		}
	}
	d.scanRunningExecutables(viewProcess, refs)
	if len(payloads) > 0 {
		d.scanAll(payloads, payloads)
	}

	var out []correlate.Signal
	for _, p := range allProcs {
		exe := trimDeleted(p.Exe)
		var files []string
		if correlate.Linkable(exe) {
			files = append(files, exe)
		}
		for _, pf := range p.PayloadFiles {
			if correlate.Linkable(pf) && !slices.Contains(files, pf) {
				files = append(files, pf)
			}
		}
		for _, f := range p.Findings {
			if f.Score == 0 {
				continue
			}
			layer := correlate.LayerProcess
			var evLayer correlate.Layer
			if procscan.KernelClass(f.Class) {
				layer = correlate.LayerKernel
			} else {
				evLayer = procEvidenceLayer(f.Class)
			}
			out = append(out, correlate.Signal{Layer: layer, EvidenceLayer: evLayer, Class: f.Class, Score: f.Score, Technique: f.Technique,
				Detail: f.Detail, Files: files, PID: p.PID, StartTicks: p.StartTicks, ProcessExe: p.Exe, Live: procscan.LiveEvidence(f.Class)})
		}
	}
	return out
}

// kernelRefusals reports exec attempts the guard refused. They are not in the
// process layer when the program has since exited, and a refused attack is still
// an attack someone should hear about.
//
// What is new is decided by what a refusal says, not by a count of lines read: the
// log is read as a window of its tail, so past that size a count stops growing and
// nothing would ever be new again.
func (d *defender) kernelRefusals(events []procscan.KernelEvent) []correlate.Signal {
	var out []correlate.Signal
	for _, e := range events {
		if !e.Denied {
			continue
		}
		key := fmt.Sprint(e.TGID, "\x00", e.StartTicks, "\x00", e.Reason, "\x00", e.Comm, "\x00", e.Exe, "\x00", e.Peer)
		if d.kernelSeen[key] {
			continue
		}
		if len(d.kernelSeen) >= defendMaxSeen {
			d.kernelSeen = map[string]bool{}
		}
		d.kernelSeen[key] = true
		tech := "T1059.004"
		switch {
		case strings.Contains(e.Reason, "memfd"):
			tech = "T1620"
		case strings.Contains(e.Reason, "file"), strings.Contains(e.Reason, "block"), strings.Contains(e.Reason, "inode"):
			tech = "T1204.002"
		}
		var files, peers []string
		if exe := trimDeleted(e.Exe); correlate.Linkable(exe) {
			files = []string{exe}
		}
		if e.Peer != "" {
			peers = []string{e.Peer}
		}
		sig := correlate.Signal{Layer: correlate.LayerKernel, Class: "kernel.refused." + e.Reason, Score: 9,
			Technique: tech, Detail: "the guard refused " + e.Exe + " from " + e.Comm + " peer " + e.Peer,
			Files: files, Peers: peers, Live: true}
		if e.Identity() {
			if p, ok := procscan.Lookup(d.procRoot, e.TGID); ok && p.StartTicks == e.StartTicks {
				sig.PID, sig.StartTicks, sig.ProcessExe = p.PID, p.StartTicks, p.Exe
			}
		}
		out = append(out, sig)
	}
	return out
}

func (d *defender) persistenceSignals() []correlate.Signal {
	result := persist.Scan(persist.Options{Root: d.persistRoot, Context: d.snapshotContext})
	flagged := result.Flagged()
	if result.Source != "" && len(result.Incomplete) > 0 && d.warn != nil {
		d.warn("[WARN] persistence: %s had %d unreadable locations", result.Source, len(result.Incomplete))
	}
	refs := make([][]string, len(flagged))
	var named []string
	for i, f := range flagged {
		if result.Source == "" {
			refs[i] = correlate.ReferencedPaths(f.Evidence)
		}
		if correlate.Linkable(f.Executable) && !slices.Contains(refs[i], f.Executable) {
			refs[i] = append(refs[i], f.Executable)
		}
		named = append(named, refs[i]...)
	}
	d.scanAll(named, named)

	out := make([]correlate.Signal, 0, len(flagged))
	for i, f := range flagged {
		out = append(out, correlate.Signal{Layer: correlate.LayerPersistence, Class: f.Class, Score: f.Score, Technique: f.Technique,
			Detail: f.Detail, Files: append([]string{f.Path}, refs[i]...)})
	}
	return out
}

// networkSignals reads the host's network plane. The files it names are the
// executables behind the sockets, which is what joins a connection to the file
// scanner's verdict on the same binary and to the persistence entry that starts
// it: a peer address on its own is a fact about the internet, while a peer plus
// a file plus an autostart entry is an incident.
func (d *defender) networkSignals() []correlate.Signal {
	res := netscan.Scan(netscan.Options{
		ProcRoot: d.procRoot, EtcRoot: d.etcRoot, Intel: d.feed.Load(), History: d.netHistory,
		Watch: d.watchlist(), Context: d.snapshotContext, Packet: d.packet,
	})
	for _, w := range res.Warnings {
		d.warn("[WARN] network: %s", report.TermSafe(w))
	}
	if res.Packet != nil {
		status := *res.Packet
		status.Observed = 0
		if status != d.lastPacket {
			d.warn("[*] network packet sensor %s", packetStatusText(*res.Packet))
			d.lastPacket = status
		}
	}

	// Scan the executables the network layer named, so a file verdict and a
	// socket meet in the correlator rather than in an operator's head.
	refs := make([]procExeRef, 0, len(res.Flagged))
	for _, f := range res.Flagged {
		refs = append(refs, procExeRef{pid: f.PID, exe: f.Exe, native: res.Source != ""})
	}
	d.scanRunningExecutables(viewNetwork, refs)

	out := make([]correlate.Signal, 0, len(res.Flagged))
	for _, f := range res.Flagged {
		if f.Advisory && f.Evidence != "" {
			f.Detail += " (" + f.Evidence + ")"
		}
		var files []string
		if exe := netscan.TrimDeleted(f.Exe); correlate.Linkable(exe) {
			files = []string{exe}
		}
		var peers []string
		if f.Peer != "" {
			peers = []string{f.Peer}
		}
		var evidenceLayer correlate.Layer
		if f.Class == netscan.ClassDeletedExecutable {
			// Both sensors read the same executable link to learn this — keep
			// them on LayerProcess so upgraded package binaries do not freeze.
			// Only an explicitly unowned non-system deleted binary talking to
			// an external peer keeps LayerNetwork so an unlinked implant can
			// confirm across process + network.
			unowned := false
			if exe := netscan.TrimDeleted(f.Exe); exe != "" && !procscan.SystemPath(exe) && f.Peer != "" && d.provenance != nil {
				if prov := d.provenance.Lookup(exe, provenance.Digests{}); prov.State == provenance.Unowned {
					unowned = true
				}
			}
			if !unowned {
				evidenceLayer = correlate.LayerProcess
			}
		}
		out = append(out, correlate.Signal{
			Layer: correlate.LayerNetwork, Class: f.Class, Score: f.Score, Technique: f.Technique,
			EvidenceLayer: evidenceLayer,
			Detail:        f.Detail, Files: files, Peers: peers, PID: f.PID, StartTicks: f.StartTicks, ProcessExe: f.ProcessExe,
			Live: f.Live, Definitive: f.Definitive, Advisory: f.Advisory,
		})
	}
	return out
}

// watchlist is the peers another source has already identified, which the
// sensor reports a connection to whatever it would otherwise have scored.
//
// Only strong remote evidence gets in: an exact identification, live state, or a
// score high enough that the other source was not guessing either. A peer
// mentioned in passing by a chatty sensor would otherwise turn every ordinary
// connection into a finding, which is how cross-domain correlation becomes
// noise instead of a second opinion.
func (d *defender) watchlist() map[string]string {
	// Pruning here as well as on ingest is what makes the expiry real: a sensor
	// that stopped writing produces no ingest pass to prune on, and its last
	// identification would otherwise stay on the watchlist for ever.
	now := d.now()
	d.mu.Lock()
	external := d.appendExternalLocked(nil, now)
	d.mu.Unlock()
	return watchlistFor(external)
}

func watchlistFor(external []correlate.Signal) map[string]string {
	if len(external) == 0 {
		return nil
	}
	out := map[string]string{}
	for _, s := range external {
		if s.Advisory || !s.Definitive && !s.Live && s.Score < 7 {
			continue
		}
		for _, p := range s.Peers {
			peer := correlate.CanonicalPeer(p)
			if peer == "" {
				continue
			}
			why := s.Host + " reported " + s.Class
			if s.Detail != "" {
				why = s.Host + ": " + s.Detail
			}
			out[peer] = why
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// networkLayer publishes the network view and releases blocks that have expired.
// On nftables the kernel releases them itself; the iptables fallback needs
// somebody to come back, and this is the layer that does.
func (d *defender) networkLayer() {
	if !d.network {
		return
	}
	signals := d.networkSignals()
	d.mu.Lock()
	var snapshot []correlate.Signal
	for _, sig := range signals {
		if sig.Advisory {
			d.events = append(d.events, sig)
		} else {
			snapshot = append(snapshot, sig)
		}
	}
	d.views[viewNetwork] = snapshot
	d.mu.Unlock()
	d.wakeCorrelate.fire()
	if d.blocker != nil {
		if recreated, err := d.blocker.Ensure(); err != nil {
			d.warn("[WARN] reconciling firewall table: %s", report.TermSafe(err.Error()))
		} else if recreated {
			d.warn("[TAMPER] CAU firewall table disappeared and was re-created")
			d.tamper("defend.tamper.firewall-cleared", "firewall",
				"CAU's firewall table was removed externally while netblock was armed and has been restored")
		}
		if n, err := d.blocker.Expire(); err != nil {
			d.warn("[WARN] releasing expired blocks: %s", report.TermSafe(err.Error()))
		} else if n > 0 {
			d.warn("[*] released %d expired network block(s)", n)
		}
	}
}

// externalEvidence is one remote signal and when this host took it in.
//
// The time is what makes the claim expire. An identification is a statement
// about an address at a moment: addresses are reassigned, and a sensor that
// stopped writing a month ago should not still be putting a peer on this host's
// watchlist, where it can confirm an incident and license a block. Holding
// evidence for as long as the daemon happens to have been up is not a policy.
type externalEvidence struct {
	sig correlate.Signal
	at  time.Time
}

// pruneExternal drops remote evidence that has aged past maxAge, then bounds
// what is left. A maxAge of 0 keeps everything, which is what --ingest-max-age 0
// asks for; the size cap applies either way, so a flooding sensor still costs
// memory it cannot exceed.
func pruneExternal(held []externalEvidence, now time.Time, maxAge time.Duration) []externalEvidence {
	if maxAge > 0 {
		kept := held[:0]
		for _, e := range held {
			if now.Sub(e.at) <= maxAge {
				kept = append(kept, e)
			}
		}
		clear(held[len(kept):])
		held = kept
	}
	if len(held) > defendMaxExternal {
		clear(held[:len(held)-defendMaxExternal])
		held = held[len(held)-defendMaxExternal:]
	}
	return held
}

// appendExternalLocked takes a fresh snapshot for either consumer. The caller
// holds d.mu so the same expiry applies even while the sensors are quiet.
func (d *defender) appendExternalLocked(signals []correlate.Signal, now time.Time) []correlate.Signal {
	d.external = pruneExternal(d.external, now, d.ingestMaxAge)
	for _, e := range d.external {
		signals = append(signals, e.sig)
	}
	return signals
}

// ingestLayer reads telemetry from other hosts and sensors.
//
// Remote evidence is accumulated rather than replaced, because it is about
// another machine's view of a peer and this host may not meet that peer for
// another hour. The list is bounded and the oldest is dropped, the same bargain
// the forwarder's queue makes: a sensor flooding events costs memory it cannot
// exceed, never detection.
func (d *defender) ingestLayer() {
	if d.feeder == nil {
		return
	}
	signals, warnings := d.feeder.Collect(d.ingestPaths)
	for _, w := range warnings {
		d.warn("[WARN] %s", report.TermSafe(w))
	}
	if len(signals) == 0 {
		return
	}
	now := d.now()
	d.mu.Lock()
	for _, sig := range signals {
		d.external = append(d.external, externalEvidence{sig: sig, at: now})
	}
	d.external = pruneExternal(d.external, now, d.ingestMaxAge)
	d.mu.Unlock()
	d.wakeCorrelate.fire()
	// A peer another source has identified changes what the network layer is
	// looking for, so it re-reads rather than waiting for its next tick.
	d.wakeNetwork.fire()
}

func (d *defender) canarySignals() []correlate.Signal {
	if d.canaryManifest == "" {
		return nil
	}
	m, err := canary.ReadManifest(d.canaryManifest)
	if err != nil {
		// Without the manifest no canary can trip, and a line on stderr is not
		// what anyone is watching for that.
		d.warn("[WARN] canary manifest: %s", report.TermSafe(err.Error()))
		d.tamper(tamperCanary, err.Error(),
			"the canary manifest cannot be read, so no canary on this host can raise an alert: "+err.Error())
		return nil
	}
	// A manifest that parses is not evidence that anything can still trip. The
	// file lives on the same disk, owned by the same UID, as the decoys it
	// describes, so one that validates while recording nothing planted is the
	// cheap way to silence every canary here: clearing the alert on it would
	// turn the tamper state off exactly when the baseline was gutted.
	if len(m.Canaries) == 0 {
		reason := "canary manifest records no planted decoy"
		d.warn("[WARN] %s: %s", reason, d.canaryManifest)
		d.tamper(tamperCanary, reason,
			"the canary manifest at "+d.canaryManifest+" records no canary, so no canary on this host can raise an alert: the baseline was emptied rather than read")
		return nil
	}
	d.clearTamper(tamperCanary)
	var out []correlate.Signal
	for _, r := range canary.Tripped(canary.Check(m)) {
		rewritten := r.Status == canary.StatusModified || r.Status == canary.StatusDeleted
		score := 4
		if rewritten {
			score = 9
		}
		out = append(out, correlate.Signal{Layer: correlate.LayerCanary, Class: "canary." + string(r.Status), Score: score,
			Technique: "T1486", Detail: r.Detail, Files: []string{r.Canary.Path}, Live: rewritten})
	}
	return out
}

func (d *defender) packageSignals() []correlate.Signal {
	dpkg, pacman, rpmRes, apkRes := &installedResult{Threshold: 8}, &installedResult{Threshold: 8}, &installedResult{Threshold: 8}, &installedResult{Threshold: 8}
	feed := d.feed.Load()
	rpmDir := ""
	apkTar := ""
	if d.hostRoot != "" {
		for _, rel := range []string{"usr/lib/sysimage/rpm", "var/lib/rpm"} {
			p := filepath.Join(d.hostRoot, rel)
			if fi, err := os.Stat(p); err == nil && fi.IsDir() {
				rpmDir = p
				break
			}
		}
		apkTar = filepath.Join(d.hostRoot, "lib/apk/db/scripts.tar")
	}
	parallel.Do(
		func() { auditDpkg(d.dpkgInfo, dpkg.Threshold, feed, dpkg) },
		func() { auditPacman(d.pacmanDir, pacman.Threshold, feed, pacman) },
		func() {
			if rpmDir != "" {
				auditRPM(rpmDir, rpmRes.Threshold, feed, rpmRes)
			}
		},
		func() {
			if apkTar != "" {
				auditAPK(apkTar, apkRes.Threshold, feed, apkRes)
			}
		},
	)
	var out []correlate.Signal
	for _, p := range slices.Concat(dpkg.Flagged, pacman.Flagged, rpmRes.Flagged, apkRes.Flagged) {
		for _, f := range p.Findings {
			var files []string
			for _, sc := range p.Scripts {
				if correlate.Linkable(sc) && !slices.Contains(files, sc) {
					files = append(files, sc)
				}
			}
			for _, ref := range correlate.ReferencedPaths(f.Evidence) {
				if !slices.Contains(files, ref) {
					files = append(files, ref)
				}
			}
			out = append(out, correlate.Signal{Layer: correlate.LayerPackage, Class: f.Class, Score: f.Score, Technique: f.Technique,
				Detail: "package " + p.Name + ": " + f.Detail, Files: files})
		}
	}
	return out
}

// loadKernelEvents reads the kernel guard log, reusing the parsed slice when
// the file's size, mtime and inode have not changed since the last pass.
// Owned solely by processLayer's goroutine.
func (d *defender) loadKernelEvents() ([]procscan.KernelEvent, error) {
	if d.kernelEvents == "" {
		return nil, nil
	}
	fi, err := os.Stat(d.kernelEvents)
	if err != nil {
		d.kernelLoaded = false
		d.kernelCache = nil
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("kernel events: %w", err)
	}
	stamp := fileStamp{fi.Size(), fi.ModTime(), nodeOf(fi)}
	if d.kernelLoaded && d.kernelStamp == stamp {
		return d.kernelCache, nil
	}
	events, err := procscan.LoadKernelEvents(d.kernelEvents)
	if err == nil {
		d.kernelStamp = stamp
		d.kernelLoaded = true
		d.kernelCache = events
	}
	return events, err
}

// processLayer reads the process table and the kernel guard's log. Refusals are
// events rather than state, so they go in once and survive however many passes
// land before the next join.
func (d *defender) processLayer() {
	if !d.process {
		return
	}
	events, err := d.loadKernelEvents()
	if err != nil {
		d.warn("[WARN] %s", report.TermSafe(err.Error()))
	}
	ps := procscan.Scan(procscan.Options{ProcRoot: d.procRoot, Intel: d.feed.Load(), KernelEvents: events, Context: d.snapshotContext})
	// A scan that stopped at a read cap saw part of a process and none of what
	// was past the cap. The daemon says so every pass, because a quiet run that
	// read half a command line is not a run that found nothing.
	for _, w := range ps.Warnings {
		if d.warn != nil && (ps.Source != "" || strings.HasPrefix(w, "partial scan:")) {
			d.warn("[WARN] %s", report.TermSafe(w))
		}
	}
	signals := d.processSignals(ps)
	refused := d.kernelRefusals(events)

	d.mu.Lock()
	d.views[viewProcess], d.ps = signals, ps
	d.events = append(d.events, refused...)
	d.mu.Unlock()
	d.wakeCorrelate.fire()
}

func (d *defender) persistenceLayer() {
	if d.persistence {
		d.publish(viewPersistence, d.persistenceSignals())
	}
}

func (d *defender) canaryLayer() { d.publish(viewCanary, d.canarySignals()) }

// behaviorLayer reads the host's own behaviour: the inventories that say
// something on this host is arranging for the next file to be missed — an
// auditor library in every process, a fanotify listener that ignores events, a
// systemd generator that adds a unit at every boot, a BPF program nobody's
// package owns.
//
// The inventories are state, not proof, so their scores sit below the
// response threshold: they corroborate, and they are published so an operator
// can see what the host is doing.
func (d *defender) behaviorLayer() { d.publish(viewBehavior, d.behaviorSignals()) }

// behaviorSignals reads the behaviour inventories and turns them into signals.
//
// The inventories are about *this host* — an auditor library in a running
// process, a fanotify listener, a systemd generator, a pinned BPF object — so
// they read the host's own filesystem, not the tree the persistence layer is
// auditing. With --persist-root pointing somewhere else, the generator
// directory and the bpffs root would be looked for on that filesystem, where
// they are absent, and the host would look like it had neither.
//
// The resolver is the defender's own and is built once: the package database is
// read and indexed once, not on every cycle. A new resolver per cycle would
// re-read every package's file list on every pass.
func (d *defender) behaviorSignals() []correlate.Signal {
	res := behavior.Check(behavior.Options{ProcRoot: d.procRoot, Root: d.hostRoot, Resolver: d.provenance})
	// The flux findings come from the watcher's stream, not from a read: the
	// tripwire is the one behaviour check that needs what happened since the
	// last cycle, which is exactly what a resident agent has and a scan does not.
	findings := append(append([]behavior.Finding{}, res.Findings...), d.flux.Findings()...)
	out := make([]correlate.Signal, 0, len(findings))
	for _, f := range findings {
		out = append(out, correlate.Signal{
			Layer:      correlate.LayerBehavior,
			Class:      f.Class,
			Score:      f.Score,
			Technique:  f.Technique,
			Detail:     f.Detail,
			PID:        f.PID,
			StartTicks: f.StartTicks,
			Files:      correlate.ReferencedPaths(f.Evidence),
			Live:       f.Class == behavior.ClassHiddenKernelModule || f.Class == behavior.ClassHiddenPID,
		})
	}
	return out
}

func (d *defender) packageDue() bool {
	return d.packageInterval > 0 && time.Since(d.lastPackage) >= d.packageInterval
}

func (d *defender) packageLayer() {
	d.lastPackage = time.Now()
	d.publish(viewPackage, d.packageSignals())
}
