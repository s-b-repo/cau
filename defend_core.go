package main

import (
	"context"
	"io"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/s-b-repo/cau/internal/behavior"
	"github.com/s-b-repo/cau/internal/correlate"
	"github.com/s-b-repo/cau/internal/forward"
	"github.com/s-b-repo/cau/internal/ingest"
	"github.com/s-b-repo/cau/internal/intel"
	"github.com/s-b-repo/cau/internal/netblock"
	"github.com/s-b-repo/cau/internal/netscan"
	"github.com/s-b-repo/cau/internal/parallel"
	"github.com/s-b-repo/cau/internal/procscan"
	"github.com/s-b-repo/cau/internal/provenance"
	"github.com/s-b-repo/cau/internal/report"
	"github.com/s-b-repo/cau/internal/sdnotify"
	"github.com/s-b-repo/cau/internal/targets"
	"github.com/s-b-repo/cau/internal/trust"
	"github.com/s-b-repo/cau/internal/watch"
	"github.com/s-b-repo/cau/scanner"
)

// Tamper classes, one per thing the agent re-reads or is redirected by while it
// runs. They are constants because the raise and the state tracking that keeps
// a persistent fault from going silent have to agree on the spelling.
const (
	tamperFeed            = "defend.tamper.feed"
	tamperSIEMRemoved     = "defend.tamper.siem-removed"
	tamperSIEMRedirected  = "defend.tamper.siem-redirected"
	tamperSIEMCertRemoved = "defend.tamper.siem-cert-pin-removed"
	tamperSIEMCertChanged = "defend.tamper.siem-cert-pin-changed"
	tamperIntegrity       = "defend.tamper.integrity-unverifiable"
	tamperConfig          = "defend.tamper.config-unusable"
	tamperForward         = "defend.tamper.siem-unusable"
	tamperCanary          = "defend.tamper.canary-unusable"
	// tamperContent is a prefix: each resource has its own class, because one
	// fingerprint per class would let a second fault hide behind the first.
	tamperContent = "defend.tamper.content-unusable."
)

// startFault is something the daemon needed from disk and could not use.
//
// Nothing on disk may stop this daemon; only a mistake on its own command line
// can. Refusing to start over a file is an off switch for whoever can plant one:
// the unit fails, systemd retries into the same fault, and the host has no EDR
// while the attacker has the machine to themselves. So each of these runs without
// what it lost and raises tamper, which is what keeps it from being the quiet
// fallback that refusing was meant to prevent: the daemon's state is reported at
// the top score, not inferred from a log line that looks healthy.
type startFault struct{ class, reason, detail string }

// Weakness classes: a guarantee the operator likely believes is in force but
// is not. Alerts for a human, never confirmation of an attack.
const (
	weakSigningKeyOnHost = "defend.weak.signing-key-on-host"
	weakSIEMOverridden   = "defend.weak.siem-pin-overridden"
	weakSIEMInsecureTLS  = "defend.weak.siem-tls-unverified"
	// weakContentDrift is the integrity-baselined files being one revision
	// behind the binary: intact, trusted, and not current.
	weakContentDrift = "defend.weak.content-drift"
)

const (
	defendMaxPending = 65536
	defendMaxFiles   = 65536
	defendMaxSeen    = 65536
	// defendMaxScans is libyara's limit on concurrent scans of one ruleset.
	defendMaxScans = 32
	// defendMaxWorkers caps resident background scan workers so the always-on
	// daemon stays responsive to real-time drops without saturating every core
	// on interactive workstations.
	defendMaxWorkers = 4
	// defendResponders bounds the incidents acted on at once in one burst.
	defendResponders = 64
	// defendAttempts is how many times a daemon task runs before it waits for its
	// next trigger, so a repeating panic can't spin.
	defendAttempts = 2
	// defendResponseRetries is how many more times a response that failed is tried,
	// and defendRetryBase the wait before the first of them, doubling each time. A
	// vault on a full disk may recover; one that never does must not loop for ever.
	defendResponseRetries = 3
	defendRetryBase       = 5 * time.Second
	// defendLineQueue is how many finished reports wait for a slow consumer before
	// the oldest is dropped, and defendFlushWait how long shutdown gives it to catch
	// up. Detection must never depend on someone reading its output.
	defendLineQueue = 4096
	defendFlushWait = 2 * time.Second
	// defendStopWait is how long a stop waits for scans in progress. A scan can't be
	// interrupted, and one large file can take a minute under load, so past this it
	// exits without them, and without closing the rules they are using.
	defendStopWait = 5 * time.Second
	// defendMemoryLimit is the heap the runtime tries to stay under, unless GOMEMLIMIT
	// says otherwise. Keeping the soft cap tight prevents the resident daemon
	// from ballooning into hundreds of megabytes of idle heap on workstations.
	defendMemoryLimit = 256 << 20
	// defendMaxExternal bounds how much telemetry from elsewhere is held for
	// correlation. Remote evidence is kept rather than consumed, because its
	// whole value is being there when this host's own layers find the other
	// half of the story minutes later.
	defendMaxExternal = 4096
	// defendRecheck spaces out rescans of a file that keeps changing while it is
	// being scanned. A file that lands and stays is scanned with no delay at all.
	defendRecheck = 100 * time.Millisecond
	// defendRacyWindow covers the kernel's timestamp granularity. A file that
	// changed this close to its scan could change again with the same timestamp,
	// so an equal stamp proves nothing yet and the next event rescans it.
	defendRacyWindow = 20 * time.Millisecond
	// defendMaxScanSize is the largest file the daemon reads. Hashing streams to the
	// end of a file, and a sparse file is any size at no cost to whoever made it: a
	// few of them would hold every scan slot for days, and all the layers behind
	// them. What is over this is reported rather than read.
	defendMaxScanSize = 1 << 30
	// defendSweepEvery re-reads the watched trees. It is what finds a file nothing
	// reported: an unavailable provider, a directory past the watch limit, a lost event.
	defendSweepEvery = 5 * time.Minute
	// defendLargeVault is the size above which files enter the vault one at a time.
	// A quarantine holds a file in memory twice over, so a burst of large ones
	// would otherwise be a way to run the daemon out of memory.
	defendLargeVault = 64 << 20
	// classTooLarge is a file over defendMaxScanSize. It says nothing about the
	// contents, so it is never a reason to move the file.
	classTooLarge = "file.too-large"
	// runningPrefix marks the verdict on a running process's bytes, read through
	// /proc, as distinct from the verdict on the file at the same path.
	runningPrefix = "\x00running\x00"
)

type fileStamp struct {
	size int64
	mod  time.Time
	node fileNode
}

// fileEntry is what the file layer last concluded about a path. Flagged entries
// are kept across cycles: that memory is what joins a file dropped now to the
// process that runs it later, which an attacker could otherwise beat by waiting.
type fileEntry struct {
	stamp  fileStamp
	signal correlate.Signal
	hit    bool
	digest string
	// racy means the scan was incomplete or the file changed too close to
	// the scan for the stamp to rule out a later change.
	racy bool
}

// layerID names one layer's latest published view of the host.
type layerID int

const (
	viewProcess layerID = iota
	viewPersistence
	viewNetwork
	viewCanary
	viewPackage
	viewSelftest
	viewBehavior
	viewExternal
)

// defendLayer declares one scheduled detection layer so cycle() (--once) and
// run() (daemon) always execute the exact same set of layers.
type defendLayer struct {
	name  string
	every time.Duration
	wake  wakeup
	run   func()
}

// defender is a set of goroutines that never wait for each other. Each layer owns
// its schedule and publishes what it sees; scan workers publish verdicts; the
// correlator joins whatever is known at that moment and hands what is new to
// goroutines of its own to act on. Evidence is shared only through the fields mu
// guards, so a slow layer delays its own news and nobody else's.
//
//	file watch ─► fileQueue ─► scan workers ──┐
//	timers, changes ─► process ────────────────┤
//	                ─► persistence ────────────┼─► correlator ─► respond + emit
//	                ─► behavior ───────────────┤    (per incident, at once)
//	                ─► canary ─────────────────┤
//	hourly ─────────► packages ────────────────┘
type defender struct {
	engine      *scanner.Engine
	procRoot    string
	persistRoot string
	// hostRoot is the filesystem the host's own surfaces are read from: the
	// systemd generator directory, the bpffs root and the package database.
	// It is the host's filesystem, not the tree the persistence layer audits.
	hostRoot string
	// provenance is the package-database index, built once and shared: the
	// behaviour layer runs on every cycle and the index is the expensive
	// part of it.
	provenance *provenance.Resolver
	// feed is swapped atomically so the refresh layer can publish a newer feed
	// without blocking readers; each reader takes a consistent snapshot.
	feed         atomic.Pointer[intel.Feed]
	feedPath     string
	feedInterval time.Duration

	process, persistence bool
	snapshotContext      context.Context
	desktopHost          bool
	// network is the NDR layer: the socket tables, the resolver configuration
	// and the neighbour table. netHistory is what gives it the analytics that
	// need more than one sample (beaconing, gateway-MAC churn), which is a
	// daemon's advantage over a one-shot scan.
	network    bool
	etcRoot    string
	netHistory *netscan.History
	packet     *netscan.PacketSensor
	lastPacket netscan.PacketStatus
	// flux is the rename-storm tripwire: a windowed count of renamed paths
	// per directory, fed from the file watcher and read by the behaviour
	// layer. It is state across cycles, which is the one thing a cycle-shaped
	// check cannot be.
	flux *behavior.Flux
	// blocker is the firewall. Network blocking is on by default, so this is
	// normally set; it is nil when --netblock=false or --report-only turned it
	// off, and also when the host has neither nftables nor iptables, which is
	// reported at startup rather than per incident. A nil blocker cannot drop a
	// packet, so every path that uses it checks first.
	blocker *netblock.Blocker
	// feeder reads telemetry from other hosts and sensors. Nil unless --ingest
	// named somewhere to read from.
	feeder       *ingest.Reader
	ingestPaths  []string
	ingestMaxAge time.Duration
	// clock is time.Now unless a test replaces it, which is what lets the
	// expiry of remote evidence be tested without waiting a day.
	clock               func() time.Time
	kernelEvents        string
	canaryManifest      string
	packageInterval     time.Duration
	dpkgInfo, pacmanDir string

	// selftest layer configuration. If selftestManifest is empty, the layer is
	// disabled: there is no baseline to compare against.
	selftestManifest string
	selftestInterval time.Duration
	selftestPubKey   selftestKey
	selftestKeyFile  string
	// selftestKeyErr is why a key that was asked for could not be used. It is
	// retried on every selftest cycle, so a repair needs no restart.
	selftestKeyErr error

	action     procscan.Action
	quarantine bool
	store      string
	blockExe   bool
	kernelBin  string

	roots []string
	// Dynamic target monitors: mounted external storage, Wine/Proton drop zones,
	// and installed VM configs/shared folders.
	watchExternal     bool
	watchWine         bool
	watchVMs          bool
	targetOpts        targets.Options
	externalPollEvery time.Duration
	targetMu          sync.Mutex
	targetWatchMu     sync.Mutex
	externalTriage    atomic.Bool
	activeExternal    map[string]targets.ExternalMount
	activeWineDirs    map[string]bool
	activeVMDirs      map[string]bool
	// exclude is what the file layer does not scan and does not respond in. It
	// comes from cau.conf and nothing else: a way to name it on the command line
	// would be a way to start the daemon blind from a terminal.
	exclude []string
	json    bool
	out     io.Writer
	warn    func(string, ...interface{})

	// sink forwards every raised incident to a SIEM. It is nil when no
	// forwarder is configured, and when it is set it never blocks emit: a
	// manager that is down or slow costs queued events, not detection.
	sink          *forward.Sink
	collectorSink *forward.Sink
	pqSink        *forward.Sink
	product       forward.Product

	// guard is the signed baseline of everything the agent reads, and answers
	// "has this been tampered with" without the caller needing to know whether
	// a baseline exists at all. cmdDefend sets it before any goroutine starts;
	// it stays nil for a defender built directly, as the tests do, and every
	// method on it is nil-safe and then means "nothing recorded".
	guard *trust.Guard

	queue   *fileQueue
	workers int
	slots   chan struct{} // bounds engine scans from every source together
	vault   chan struct{} // one large file entering the vault at a time
	// sweepEvery is how often the sweep runs with nothing asking for it.
	sweepEvery time.Duration
	scanning   stripes // one scan of a path at a time
	acting     stripes // one response to a file at a time
	sweepDue   atomic.Bool
	// watchLostReported says the "still unwatched" warning has been logged
	// once. A path the sweep healed is progress; the ones that never come
	// back are a standing fact about the host, not news every cycle.
	watchLostReported atomic.Bool

	wakeProcess, wakePersistence, wakeCanary, wakeSweep, wakeCorrelate, wakeSelftest, wakeFeed wakeup
	wakeNetwork, wakeIngest, wakeBehavior                                                      wakeup

	outMu sync.Mutex
	// lines carries finished reports to the writer while the daemon runs, so a
	// consumer that stops reading costs the reports it isn't reading and nothing
	// else. It is nil in a synchronous run, which writes directly.
	lines     chan []byte
	unwritten atomic.Int64
	flushWait time.Duration
	// stopWait is defendStopWait, and abandoned says a stop gave up waiting on a
	// scan, which then still holds the engine.
	stopWait  time.Duration
	abandoned atomic.Bool
	// retryBase is the wait before a failed response is tried again.
	retryBase time.Duration

	// Owned by one layer's goroutine, which never runs twice at once.
	lastPackage  time.Time
	kernelSeen   map[string]bool // refusals already reported
	kernelStamp  fileStamp
	kernelLoaded bool
	kernelCache  []procscan.KernelEvent

	mu sync.Mutex
	// running is the executables each layer is currently reading through /proc,
	// by layer. keepRunning prunes a verdict only when no layer names it.
	running  map[layerID][]string
	external []externalEvidence
	files    map[string]fileEntry
	hits     map[string]correlate.Signal // the flagged entries of files
	views    map[layerID][]correlate.Signal
	events   []correlate.Signal // once-only evidence, consumed by the next join
	seen     map[string]bool
	seenOld  map[string]bool // the generation before seen, see markRaised
	retries  map[string]int  // failed responses tried again, by fingerprint
	// retryTimers tracks pending retryLater timers so shutdown stops them cleanly.
	retryTimers map[*time.Timer]struct{}
	stopping    bool
	// tamperMemo is the last reason raised per tamper class, so a resource that
	// stays bad is reported when its state changes rather than on every check.
	tamperMemo map[string]string
	// ps is the process table the process view came from. A view that old is fine
	// to act on: procscan.Respond re-reads identity before any signal.
	ps *procscan.Result
}

// ready sets up everything a defender needs to run, in either mode.
func (d *defender) ready() *defender {
	d.queue = newFileQueue(defendMaxPending, defendRecheck)
	// Use a fraction of host CPUs (at least 2, at most defendMaxWorkers) so
	// resident scanning leaves ample headroom for interactive work while still
	// dedicating workers to live drops and background sweeps.
	d.workers = max(2, min(runtime.GOMAXPROCS(0)/3, min(defendMaxWorkers, defendMaxScans)))
	d.slots = make(chan struct{}, d.workers)
	if d.engine != nil {
		d.engine.IntelSource = d.feed.Load // the engine sees a reloaded feed too
	}
	d.vault = make(chan struct{}, 1)
	d.sweepEvery = defendSweepEvery
	if d.externalPollEvery <= 0 {
		d.externalPollEvery = defendExternalPollEvery
	}
	d.activeExternal = map[string]targets.ExternalMount{}
	d.activeWineDirs = map[string]bool{}
	d.activeVMDirs = map[string]bool{}
	d.kernelSeen = map[string]bool{}
	d.seenOld, d.retries = map[string]bool{}, map[string]int{}
	d.retryTimers = map[*time.Timer]struct{}{}
	d.retryBase, d.flushWait, d.stopWait = defendRetryBase, defendFlushWait, defendStopWait
	d.wakeProcess, d.wakePersistence, d.wakeCanary, d.wakeSweep, d.wakeCorrelate =
		newWakeup(), newWakeup(), newWakeup(), newWakeup(), newWakeup()
	d.wakeSelftest, d.wakeFeed = newWakeup(), newWakeup()
	d.wakeNetwork, d.wakeIngest, d.wakeBehavior = newWakeup(), newWakeup(), newWakeup()
	d.netHistory = netscan.NewHistory()
	d.flux = behavior.NewFlux()
	d.files, d.hits, d.seen = map[string]fileEntry{}, map[string]correlate.Signal{}, map[string]bool{}
	d.views = map[layerID][]correlate.Signal{}
	d.tamperMemo = map[string]string{}
	d.running = map[layerID][]string{}
	// Pre-clean exclusions once so excluded() avoids cleaning every entry on
	// every file event and walk step.
	if len(d.exclude) > 0 {
		cleaned := make([]string, len(d.exclude))
		for i, e := range d.exclude {
			cleaned[i] = filepath.Clean(e)
		}
		d.exclude = cleaned
	}
	return d
}

// scheduledLayers returns the host/telemetry layers active for this defender in
// daemon mode. Having one table guarantees daemon mode and --once never drift.
func (d *defender) scheduledLayers(interval time.Duration) []defendLayer {
	layers := []defendLayer{
		{name: "process", every: interval, wake: d.wakeProcess, run: d.processLayer},
		{name: "persistence", every: interval, wake: d.wakePersistence, run: d.persistenceLayer},
		{name: "behavior", every: interval, wake: d.wakeBehavior, run: d.behaviorLayer},
	}
	if d.network {
		layers = append(layers, defendLayer{name: "network", every: interval, wake: d.wakeNetwork, run: d.networkLayer})
	}
	if d.feeder != nil {
		layers = append(layers, defendLayer{name: "ingest", every: interval, wake: d.wakeIngest, run: d.ingestLayer})
	}
	layers = append(layers, defendLayer{name: "canary", every: interval, wake: d.wakeCanary, run: d.canaryLayer})
	if d.packageInterval > 0 {
		layers = append(layers, defendLayer{name: "package", every: d.packageInterval, run: d.packageLayer})
	}
	if d.selftestInterval > 0 && (d.selftestManifest != "" || d.guard.Fault() != nil) {
		layers = append(layers, defendLayer{name: "selftest", every: d.selftestInterval, wake: d.wakeSelftest, run: d.selftestLayer})
	}
	if d.feedInterval > 0 && d.feedPath != "" {
		layers = append(layers, defendLayer{name: "feed", every: d.feedInterval, wake: d.wakeFeed, run: d.feedLayer})
	}
	return layers
}

// once queues evidence that describes a moment rather than a state, so the next
// join sees it and no later one repeats it. A layer's view is replaced wholesale
// each pass, which is right for "what is true now" and wrong for "this happened".
func (d *defender) once(sig correlate.Signal) {
	d.mu.Lock()
	d.events = append(d.events, sig)
	d.mu.Unlock()
	d.wakeCorrelate.fire()
}

// alertCrash puts a crashed task on the incident stream, where an operator is
// watching, rather than only in the service log. It goes straight out instead of
// through the correlator, which may be the part that crashed. Once per task is
// enough to be told; the log has every occurrence.
func (d *defender) alertCrash(task string) {
	sig := correlate.Signal{Layer: correlate.LayerSelf, Class: "defend.crash." + task, Score: 5,
		Detail: "the " + task + " task panicked, so something may have gone unseen while it was down; the stack is in the service log"}
	inc := correlate.Build([]correlate.Signal{sig})[0]
	fp := inc.Fingerprint()
	d.mu.Lock()
	already := d.raised(fp)
	d.markRaised(fp)
	d.mu.Unlock()
	if !already {
		d.emit(inc, nil)
	}
}

// raised reports whether an incident has been raised. The caller holds mu.
func (d *defender) raised(fp string) bool {
	if d.seen[fp] {
		return true
	}
	if d.seenOld[fp] {
		// Promote to the current generation so a standing incident is not
		// re-raised when the older one rolls off.
		d.seen[fp] = true
		return true
	}
	return false
}

// markRaised remembers fp, rolling the generations at the cap so memory stays
// bounded without forgetting every incident raised before the roll.
func (d *defender) markRaised(fp string) {
	if len(d.seen) >= defendMaxSeen {
		d.seenOld, d.seen = d.seen, map[string]bool{}
	}
	d.seen[fp] = true
}

// unraise forgets fp so the incident can be raised again. The caller holds mu.
func (d *defender) unraise(fp string) {
	delete(d.seen, fp)
	delete(d.seenOld, fp)
}

// retryLater asks the correlator to raise inc again after a backoff, when a
// response failed and might succeed on a later try. The incident is re-evaluated
// as it stands then, and through PlanFor like everything else. It is bounded per
// incident, and each attempt reports its own outcome.
func (d *defender) retryLater(inc correlate.Incident) {
	fp := inc.Fingerprint()
	d.mu.Lock()
	if d.stopping {
		d.mu.Unlock()
		return
	}
	n := d.retries[fp]
	if n >= defendResponseRetries {
		d.mu.Unlock()
		return
	}
	if len(d.retries) >= defendMaxSeen {
		d.retries = map[string]int{}
	}
	d.retries[fp] = n + 1
	var timer *time.Timer
	timer = time.AfterFunc(d.retryBase<<n, func() {
		d.mu.Lock()
		delete(d.retryTimers, timer)
		if d.stopping {
			d.mu.Unlock()
			return
		}
		d.unraise(fp)
		d.mu.Unlock()
		d.wakeCorrelate.fire()
	})
	if d.retryTimers == nil {
		d.retryTimers = map[*time.Timer]struct{}{}
	}
	d.retryTimers[timer] = struct{}{}
	d.mu.Unlock()
}

func (d *defender) stopRetryTimers() {
	d.mu.Lock()
	d.stopping = true
	for t := range d.retryTimers {
		t.Stop()
	}
	clear(d.retryTimers)
	d.mu.Unlock()
}

// cycle runs every layer and every queued file at once, waits for all of it, and
// acts on what is new. It is the whole of --once; the daemon runs the same parts
// without the waiting.
func (d *defender) cycle() []correlate.Incident {
	// Telemetry from elsewhere is read first, and only here: it is a few file
	// reads, and it is what puts a peer on the sensor's watchlist, so a single
	// --once run can still join another source's identification to this host's
	// own quiet connection. In the daemon nothing waits — the ingest layer fires
	// the network layer when it learns something new.
	d.ingestLayer()
	parallel.Do(d.processLayer, d.persistenceLayer, d.networkLayer, d.canaryLayer, d.selftestLayer, d.behaviorLayer, func() {
		d.drainFiles(func() { d.syncTargets(nil) })
	}, func() {
		if d.packageDue() {
			d.packageLayer()
		}
	})
	fresh, ps := d.join()
	d.act(fresh, ps, true)
	return fresh
}

// join correlates everything known now and returns what has not been raised. It
// is one call at a time only because a join has to see one view of the evidence.
// It does no I/O, so everything feeding it and everything it feeds keeps running.
func (d *defender) join() ([]correlate.Incident, *procscan.Result) {
	now := d.now()
	d.mu.Lock()
	signals := append([]correlate.Signal(nil), d.events...)
	taken := len(d.events)
	signals = d.appendExternalLocked(signals, now)
	external := signals[taken:]
	for id, view := range d.views {
		if id == viewNetwork {
			signals = appendNetworkView(signals, view, external)
			continue
		}
		signals = append(signals, view...)
	}
	// A file and the process running it usually agree, and that is one opinion.
	opinions := make(map[string]bool, len(d.hits))
	for _, sig := range d.hits {
		if o := sig.Files[0] + "\x00" + sig.Class; !opinions[o] {
			opinions[o] = true
			signals = append(signals, sig)
		}
	}
	ps := d.ps
	d.mu.Unlock()

	incidents := correlate.Build(signals)

	d.mu.Lock()
	defer d.mu.Unlock()
	// Only now: a panic above leaves them in place for the retry.
	clear(d.events[:taken])
	if taken == len(d.events) {
		d.events = d.events[:0]
	} else {
		rem := copy(d.events, d.events[taken:])
		clear(d.events[rem:])
		d.events = d.events[:rem]
	}
	var fresh []correlate.Incident
	for _, inc := range incidents {
		if len(inc.Signals) == 1 && inc.Signals[0].Advisory && inc.Signals[0].Host == "" {
			fresh = append(fresh, inc) // the packet sensor applies its own cooldown
			continue
		}
		fp := inc.Fingerprint()
		if d.raised(fp) {
			continue
		}
		d.markRaised(fp)
		fresh = append(fresh, inc)
	}
	return fresh, ps
}

// Revalidate watchlist-dependent findings using the same remote evidence as
// this join. The last socket scan may still hold an expired watchlist entry.
func appendNetworkView(signals, network, external []correlate.Signal) []correlate.Signal {
	watch := func(s correlate.Signal) bool { return s.Class == netscan.ClassWatchlistEgress }
	var active map[string]string
	for _, sig := range network {
		if !watch(sig) {
			signals = append(signals, sig)
			continue
		}
		if active == nil {
			active = watchlistFor(external)
		}
		for _, p := range sig.Peers {
			if _, ok := active[correlate.CanonicalPeer(p)]; ok {
				signals = append(signals, sig)
				break
			}
		}
	}
	return signals
}

// responseLimiter bounds how many incident responses run at once. Excess
// responses queue (they are not dropped — a dropped response is a lost
// quarantine), and every queueing is logged with a running count so a
// backlog is visible rather than silent. inflight counts spawned-but-not-
// finished responses for the shutdown deadline's unfinished report.
type responseLimiter struct {
	sem      chan struct{}
	inflight atomic.Int64
	queued   atomic.Int64 // cumulative responses that had to wait
	logf     func(format string, args ...interface{})
}

func newResponseLimiter(n int, logf func(string, ...interface{})) *responseLimiter {
	return &responseLimiter{sem: make(chan struct{}, n), logf: logf}
}

func (l *responseLimiter) run(fn func()) {
	l.inflight.Add(1)
	defer l.inflight.Add(-1)
	select {
	case l.sem <- struct{}{}:
	default:
		n := l.queued.Add(1)
		if l.logf != nil {
			l.logf("[WARN] response capacity reached: queueing response (queueing event %d, %d unfinished)", n, l.inflight.Load())
		}
		l.sem <- struct{}{} // queue until a slot frees
	}
	defer func() { <-l.sem }()
	fn()
}

// run starts everything and waits for stop. Nothing here runs in sequence: each
// layer, each scan worker, the sweep and the correlator is its own goroutine with
// its own trigger, carrying the daemon's protections, because this is the
// long-lived privileged process an attacker most wants gone. A panic costs one
// pass of one part.
func (d *defender) run(w *watch.Watcher, interval time.Duration, stop <-chan struct{}, status func(string, ...interface{})) {
	// guarded runs fn up to attempts times, stopping at the first that completes.
	// Every panic is logged and raised as an alert: a retry that works still means
	// part of the defence went down for a moment on this host.
	guarded := func(task string, attempts int, fn func()) {
		for range attempts {
			if !runCycle(fn, status) {
				break
			}
			status("[WARN] the defend %s task crashed and was recovered", task)
			runCycle(func() { d.alertCrash(task) }, status)
		}
		if sdnotify.Enabled() {
			_ = sdnotify.Watchdog()
		}
	}
	// Scan something harmless before taking work. Filters are built on first use, and
	// that must not be paid by the first file to land, which may be the attack.
	d.engine.ScanFile("/proc/self/status")

	// The channel is never closed: a scan abandoned at shutdown can still report
	// something after the writer has gone, and that must be a line nobody reads
	// rather than a send on a closed channel.
	d.lines = make(chan []byte, defendLineQueue)
	flush, flushed := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(flushed)
		for {
			select {
			case line := <-d.lines:
				_, _ = d.out.Write(line)
			case <-flush:
				for {
					select {
					case line := <-d.lines:
						_, _ = d.out.Write(line)
					default:
						return
					}
				}
			}
		}
	}()

	// Three groups, because a stop treats them differently. Scanning work can be
	// left behind, the correlator can't start anything once it has gone, and a
	// response is always seen through: a half-done quarantine is worse than a late
	// exit, and the helpers it runs have timeouts of their own.
	var wg, correlator, responses, watchWG sync.WaitGroup
	startIn := func(group *sync.WaitGroup, fn func()) {
		group.Add(1)
		go func() {
			defer group.Done()
			fn()
		}()
	}
	start := func(fn func()) { startIn(&wg, fn) }
	// loopIn runs fn now, then on every tick and every wake until stop. A pass in
	// progress is never interrupted.
	loopIn := func(group *sync.WaitGroup, task string, every time.Duration, wake wakeup, fn func()) {
		startIn(group, func() {
			guarded(task, defendAttempts, fn)
			var tick <-chan time.Time
			if every > 0 {
				t := time.NewTicker(every)
				defer t.Stop()
				tick = t.C
			}
			for {
				select {
				case <-stop:
					return
				case <-tick:
				case <-wake:
				}
				guarded(task, defendAttempts, fn)
			}
		})
	}
	loop := func(task string, every time.Duration, wake wakeup, fn func()) {
		loopIn(&wg, task, every, wake, fn)
	}

	for i := range d.workers {
		start(func() {
			for finished := false; !finished; {
				select {
				case <-stop:
					return
				default:
				}
				guarded("scan", defendAttempts, func() {
					// Only worker 0 drains the background sweep backlog so a
					// periodic tree sweep never takes more than one core, while
					// every worker serves newly dropped live files at once.
					d.scanWorker(i != 0)
					finished = true
				})
				if !finished {
					// Back off on persistent scan panics instead of spinning CPU.
					retryTimer := time.NewTimer(defendRecheck) // audit:ok stopped on stop channel or drained on retryTimer.C
					select {
					case <-stop:
						retryTimer.Stop()
						return
					case <-retryTimer.C:
					}
				}
			}
		})
	}
	// A response is not retried: part of it may already have happened, and it can
	// be read in the alert that follows. Concurrent responses are bounded
	// (defendResponders, the same fan-out d.act uses per incident): excess
	// joins queue on the limiter and say so, instead of spawning unbounded
	// response goroutines against a slow vault or firewall.
	limiter := newResponseLimiter(defendResponders, status)
	act := func(fresh []correlate.Incident, ps *procscan.Result) {
		guarded("response", 1, func() { d.act(fresh, ps, false) })
	}
	loopIn(&correlator, "correlate", 0, d.wakeCorrelate, func() {
		if fresh, ps := d.join(); len(fresh) > 0 {
			startIn(&responses, func() { limiter.run(func() { act(fresh, ps) }) })
		}
	})
	loop("sweep", d.sweepEvery, d.wakeSweep, func() {
		d.sweepDue.Store(false)
		d.sweepRoots()
		d.healWatch(w, status)
	})
	if d.watchExternal {
		loop("external-mounts", d.externalPollEvery, nil, func() {
			d.syncExternalMounts(w)
		})
	}
	if d.watchWine || d.watchVMs {
		loop("target-discovery", interval, nil, func() {
			d.syncDiscoveredTargets(w, false)
		})
	}
	for _, layer := range d.scheduledLayers(interval) {
		loop(layer.name, layer.every, layer.wake, layer.run)
	}
	if w != nil {
		watchWG.Add(1)
		go func() {
			defer watchWG.Done()
			var incomplete atomic.Bool
			incomplete.Store(w.Truncated())
			err := w.Run(func(e watch.Event) {
				if e.Overflow {
					if w.Truncated() && incomplete.CompareAndSwap(false, true) {
						status("[WARN] a watched tree lost real-time coverage, relying on the %s file sweep for gaps", d.sweepEvery)
					}
					// Lost events can hide a change to what runs at boot as
					// easily as a new file, and a sweep only finds files.
					d.requestSweep()
					d.wakeHostLayers()
				} else {
					// The rename-storm tripwire counts what moved, not what was
					// written: a platform that names the kind gives it a rename,
					// and a creation or symlink is not the behavior it watches for.
					if e.Kind != watch.KindSymlink {
						d.flux.Record(e.Path, e.Kind == watch.KindRenamed)
					}
					d.enqueue(e.Path)
				}
			})
			if err != nil {
				status("[WARN] real-time watch stopped: %s. File coverage falls back to the %s sweep",
					report.TermSafe(err.Error()), d.sweepEvery)
				d.requestSweep()
				d.wakeHostLayers()
			}
		}()
	}

	<-stop
	if w != nil {
		_ = w.Close()
		watchWG.Wait()
	}
	d.stopRetryTimers()
	d.queue.close()
	correlator.Wait() // nothing starts a response after this
	settled := make(chan struct{})
	go func() {
		wg.Wait()
		close(settled)
	}()
	select {
	case <-settled:
	case <-time.After(d.stopWait):
		d.abandoned.Store(true)
		status("[WARN] exiting with a scan still running: it can't be interrupted, and nothing depends on it")
	}
	// Responses get the same deadline as scans: seen through promptly, but
	// a wedged helper (bounded by its own timeouts, which can exceed
	// stopWait) must not hold the stop hostage — say how many were in
	// flight when the deadline passed, then proceed.
	responsesDone := make(chan struct{})
	go func() {
		responses.Wait()
		close(responsesDone)
	}()
	select {
	case <-responsesDone:
	case <-time.After(d.stopWait):
		status("[WARN] exiting with %d response(s) unfinished after %s; they may still be acting", limiter.inflight.Load(), d.stopWait)
	}
	// Whatever finished during the shutdown is still worth reporting.
	fresh, ps := []correlate.Incident(nil), (*procscan.Result)(nil)
	guarded("correlate", 1, func() { fresh, ps = d.join() })
	act(fresh, ps)

	// A consumer that has stopped reading gets a moment and no more: this is the
	// last thing between a stop request and exiting.
	close(flush)
	select {
	case <-flushed:
	case <-time.After(d.flushWait):
		status("[WARN] output is not being read: exiting with %d report(s) unwritten", len(d.lines))
	}
	if n := d.unwritten.Load(); n > 0 {
		status("[WARN] %d report(s) were dropped because output was not being read", n)
	}
}
