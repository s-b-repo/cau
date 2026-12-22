// Package correlate joins what the detection layers see into incidents.
//
// Each layer answers its own question and is blind to the others. The process
// scanner finds a shell and never reads its file; the persistence audit finds a
// cron line and never scans what it runs; the file scanner reads what it is
// pointed at. An attack is one thing seen from several sides, so this package
// joins signals that share an artefact: a process, its executable and the
// autostart entry that brings it back become one incident.
//
// It is a pure function of its input, which is what makes the response policy
// reviewable: Confirmed decides what a machine may act on, and it can be tested
// without a host or an attack.
package correlate

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"

	"github.com/s-b-repo/cau/internal/parallel"
)

// Layer is the detection layer a signal came from.
type Layer string

// Layers.
const (
	LayerProcess     Layer = "process"
	LayerFile        Layer = "file"
	LayerPersistence Layer = "persistence"
	LayerKernel      Layer = "kernel"
	LayerCanary      Layer = "canary"
	LayerPackage     Layer = "package"
	// LayerBehavior is the host's own behaviour: the inventories that say
	// something on this host is arranging for the next file to be missed.
	LayerBehavior Layer = "behavior"
	// LayerNetwork is the network plane as the host's own kernel sees it: which
	// process holds which socket, where it is talking to, what the resolver and
	// the neighbour table say.
	LayerNetwork Layer = "network"
	// LayerExternal is telemetry from somewhere else — another cau host, a
	// firewall, an IDS, anything that speaks one of the formats the ingest
	// package reads. It is what makes a cross-host incident possible, and it is
	// never acted on by machine: see PlanFor.
	LayerExternal Layer = "external"
	// LayerSelf is the agent reporting on itself: a task crashed, so something may
	// have gone unseen, or its detection content no longer matches its baseline.
	// These name no file and no process, so PlanFor gives them nothing to act on.
	// Whether one confirms depends on Live: a crash does not, tampering does.
	LayerSelf Layer = "self"
)

// Signal is one layer's finding. Files and PID are what link it to others.
type Signal struct {
	Layer Layer  `json:"layer"`
	Class string `json:"class"`
	Score int    `json:"score"`
	// EvidenceLayer overrides the layer used for corroboration when a sensor
	// reports evidence already visible to another layer.
	EvidenceLayer Layer `json:"evidence_layer,omitempty"`
	// Technique is an ATT&CK id, or several separated by commas.
	Technique  string   `json:"technique,omitempty"`
	Detail     string   `json:"detail,omitempty"`
	Files      []string `json:"files,omitempty"`
	FileHashes []string `json:"file_hashes,omitempty"`
	Domains    []string `json:"domains,omitempty"`
	PID        int      `json:"pid,omitempty"`
	PPID       int      `json:"ppid,omitempty"`
	StartTicks uint64   `json:"start_ticks,omitempty"`
	ProcessExe string   `json:"-"`
	// Live marks evidence of a running attack, a state of the host rather than
	// text that describes one: a shell's stdio really is a socket. Argv and file
	// contents are never live, because `grep "/dev/tcp" notes` holds the same
	// text as the attack.
	Live bool `json:"live,omitempty"`
	// Definitive marks an exact identification: a hash or YARA hit.
	Definitive bool `json:"definitive,omitempty"`
	// Advisory evidence is reported independently and cannot support response.
	Advisory bool `json:"advisory,omitempty"`
	// Peers are the remote network addresses this signal is about. They link a
	// network signal to every other signal about the same peer, and they are
	// what a block acts on.
	Peers []string `json:"peers,omitempty"`
	// Host is where the signal was observed. Empty means this host, which is
	// what every local layer leaves it as. A named host comes from ingested
	// telemetry, and it scopes the links: two hosts each with a /tmp/x are two
	// artefacts, not one, and only this host's artefacts may be acted on.
	Host string `json:"host,omitempty"`
}

// Incident is every signal about one artefact.
type Incident struct {
	ID         string   `json:"id"`
	Files      []string `json:"files,omitempty"`
	FileHashes []string `json:"file_hashes,omitempty"`
	Domains    []string `json:"domains,omitempty"`
	PIDs       []int    `json:"pids,omitempty"`
	// Peers are the remote addresses this incident involves.
	Peers []string `json:"peers,omitempty"`
	// Hosts are the hosts it was seen on, named only when more than this one is
	// involved: a local-only incident leaves it empty.
	Hosts      []string `json:"hosts,omitempty"`
	Layers     []Layer  `json:"layers"`
	Techniques []string `json:"techniques,omitempty"`
	Score      int      `json:"score"`
	Confirmed  bool     `json:"confirmed"`
	// Why says what confirmed it, or what is missing.
	Why     string   `json:"why"`
	Signals []Signal `json:"signals"`
}

// IncidentRecord is the canonical JSONL envelope emitted by cau defend and
// consumed by cau notify and cross-host ingest.
type IncidentRecord struct {
	Time     string   `json:"time,omitempty"`
	Incident Incident `json:"incident"`
	Actions  []string `json:"actions,omitempty"`
}

// systemPrefixes hold programs the host itself runs. They never link signals:
// every shell on the machine has /usr/bin/bash as its executable, so joining on
// it would merge every unrelated incident into one.
var systemPrefixes = []string{"/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/boot/", "/proc/", "/sys/", "/dev/null", "/dev/tty", "/dev/pts/"}

// windowsProtectedProgramDataSubtrees holds well-known OS/vendor/CAU subtrees
// under C:\ProgramData that should not correlate unrelated incidents together
// or be touched by automated quarantine. Arbitrary user-writable subtrees under
// C:\ProgramData\<name> remain linkable because malware frequently stages there.
var windowsProtectedProgramDataSubtrees = []string{
	"programdata/cau",
	"programdata/microsoft/windows defender",
	"programdata/microsoft/windows/wer",
	"programdata/package cache",
}

// windowsNonQuarantinableProgramDataSubtrees adds shared startup folders that
// stay visible as linkable evidence but remain an alert for a human rather than
// an automated quarantine target.
var windowsNonQuarantinableProgramDataSubtrees = []string{
	"programdata/microsoft/windows/start menu/programs/startup",
}

func windowsCleanSlashLower(p string) (string, bool) {
	norm := strings.ToLower(strings.ReplaceAll(p, `\`, "/"))
	if strings.HasPrefix(norm, "//./") || strings.HasPrefix(norm, "//?/globalroot") || strings.HasPrefix(norm, "//?/volume{") {
		return "", false
	}
	norm = strings.TrimPrefix(norm, "//?/")
	if strings.HasPrefix(norm, "globalroot/") || norm == "globalroot" || strings.HasPrefix(norm, "volume{") {
		return "", false
	}
	if len(norm) < 4 || norm[0] < 'a' || norm[0] > 'z' || norm[1] != ':' || norm[2] != '/' {
		return "", false
	}
	if strings.Contains(norm[2:], ":") {
		return "", false
	}
	// Collapse dot segments without depending on host OS separator rules.
	var parts []string
	for _, seg := range strings.Split(norm[3:], "/") {
		switch seg {
		case "", ".":
		case "..":
			if len(parts) > 0 {
				parts = parts[:len(parts)-1] // audit:ok guarded by len(parts) > 0 above
			}
		default:
			parts = append(parts, seg)
		}
	}
	if len(parts) == 0 {
		return "", false
	}
	return strings.Join(parts, "/"), true
}

func hasRelPrefix(rel, prefix string) bool {
	return rel == prefix || strings.HasPrefix(rel, prefix+"/")
}

func windowsLinkable(path string) bool {
	rel, ok := windowsCleanSlashLower(path)
	if !ok {
		return false
	}
	first, _, _ := strings.Cut(rel, "/")
	if first == "windows" || first == "program files" || first == "program files (x86)" {
		return false
	}
	for _, pre := range windowsProtectedProgramDataSubtrees {
		if hasRelPrefix(rel, pre) {
			return false
		}
	}
	return true
}

func windowsQuarantinable(path string) bool {
	rel, ok := windowsCleanSlashLower(path)
	if !ok {
		return false
	}
	if !windowsLinkable(path) {
		return false
	}
	for _, pre := range windowsNonQuarantinableProgramDataSubtrees {
		if hasRelPrefix(rel, pre) {
			return false
		}
	}
	return true
}

// Linkable reports whether a path identifies an artefact worth joining on, and
// worth acting on.
func Linkable(path string) bool {
	if runtime.GOOS == "windows" && filepath.IsAbs(path) {
		return windowsLinkable(path)
	}
	if !strings.HasPrefix(path, "/") {
		return false
	}
	if runtime.GOOS == "darwin" {
		norm := strings.ToLower(macNormalizeDataVolume(filepath.Clean(path))) + "/"
		if strings.HasPrefix(norm, "/system/") {
			return false
		}
	}
	for _, p := range systemPrefixes {
		if strings.HasPrefix(path, p) {
			return false
		}
	}
	return true
}

var pathRe = regexp.MustCompile(`(?:^|[\s'"=:;(|&<>])(/[A-Za-z0-9._/+@-]+)`)
var winPathRe = regexp.MustCompile(`(?:^|[\s'"=:;(|&<>])([A-Za-z]:\\[^\s'"<>|]+)`)

// ReferencedPaths extracts the linkable absolute paths named in a line of
// configuration, so a cron entry links to the file it runs.
func ReferencedPaths(text string) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range pathRe.FindAllStringSubmatch(text, 32) {
		p := strings.TrimRight(m[1], ".,/")
		if Linkable(p) && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if runtime.GOOS == "windows" {
		for _, m := range winPathRe.FindAllStringSubmatch(text, 32) {
			p := strings.TrimRight(m[1], `.,\`)
			if Linkable(p) && !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	return out
}

// macNormalizeDataVolume strips the APFS /System/Volumes/Data firmlink prefix
// on macOS so writable user paths on the Data volume are not mistaken for the
// sealed /System volume.
func macNormalizeDataVolume(p string) string {
	lower := strings.ToLower(p)
	const dataPrefix = "/system/volumes/data"
	if lower == dataPrefix {
		return "/"
	}
	if strings.HasPrefix(lower, dataPrefix+"/") {
		return p[len(dataPrefix):]
	}
	return p
}

// CanonicalHash validates and lowercases a 64-hex SHA-256 digest for cross-host linking.
func CanonicalHash(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimPrefix(h, "sha256:")
	if len(h) != 64 {
		return ""
	}
	for i := 0; i < 64; i++ {
		c := h[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return ""
		}
	}
	return h
}

// CanonicalDomain normalizes a domain name suitable for cross-host correlation.
func CanonicalDomain(d string) string {
	d = strings.ToLower(strings.Trim(strings.TrimSpace(d), "."))
	if len(d) < 4 || len(d) > 253 || !strings.ContainsRune(d, '.') || strings.ContainsAny(d, " /\\:@") {
		return ""
	}
	if d == "localhost" || strings.HasSuffix(d, ".localhost") || strings.HasSuffix(d, ".local") || strings.HasSuffix(d, ".internal") {
		return ""
	}
	if net.ParseIP(d) != nil {
		return ""
	}
	return d
}

// LinkablePeer reports whether a remote address identifies a peer worth joining
// signals on, and worth acting on. A peer on this host, or one that stands for
// every host or for a group of them, identifies nothing: joining on it would
// merge every unrelated incident, and blocking it would cut the host off.
func LinkablePeer(addr string) bool {
	return CanonicalPeer(addr) != ""
}

// CanonicalPeer returns the address used to join observations and plan blocks.
// Addresses unsuitable for correlation return an empty string.
func CanonicalPeer(addr string) string {
	ip := net.ParseIP(strings.TrimSpace(addr))
	if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() {
		return ""
	}
	return ip.String()
}

// union is a disjoint set over signal indexes.
type union []int

func (u union) find(i int) int {
	for u[i] != i {
		u[i] = u[u[i]]
		i = u[i]
	}
	return i
}

func (u union) join(a, b int) { u[u.find(a)] = u.find(b) }

// Build groups signals sharing a file or a process, strongest incident first.
func Build(signals []Signal) []Incident {
	u := make(union, len(signals))
	for i := range u {
		u[i] = i
	}
	type linkKey struct {
		kind        byte
		host, value string
		pid         int
		startTicks  uint64
	}
	first := map[linkKey]int{}
	link := func(key linkKey, i int) {
		if j, ok := first[key]; ok {
			u.join(i, j)
		} else {
			first[key] = i
		}
	}
	// Track unique non-zero StartTicks per (host, pid) so a sensor lacking
	// StartTicks (StartTicks == 0) still joins a live process when that PID
	// was not recycled inside the same batch.
	type hostPID struct {
		host string
		pid  int
	}
	pidTicks := map[hostPID]uint64{}
	pidAmbig := map[hostPID]bool{}
	for _, s := range signals {
		if s.Advisory || s.PID <= 0 || s.StartTicks == 0 {
			continue
		}
		hp := hostPID{s.Host, s.PID}
		if prev, ok := pidTicks[hp]; ok && prev != s.StartTicks {
			pidAmbig[hp] = true
		} else {
			pidTicks[hp] = s.StartTicks
		}
	}
	for i, s := range signals {
		if s.Advisory {
			continue
		}
		// Every artefact key carries the host it was seen on. Without that, one
		// host's /tmp/payload and another's would be joined into a single
		// incident and a response planned for the wrong machine.
		for _, f := range s.Files {
			if Linkable(f) {
				link(linkKey{kind: 'f', host: s.Host, value: f}, i)
			}
		}
		if s.PID > 0 {
			ticks := s.StartTicks
			if ticks == 0 {
				hp := hostPID{s.Host, s.PID}
				if !pidAmbig[hp] {
					ticks = pidTicks[hp]
				}
			}
			link(linkKey{kind: 'p', host: s.Host, pid: s.PID, startTicks: ticks}, i)
		}
		// Peers, SHA-256 file hashes, and domains join ACROSS hosts on purpose:
		// the same C2 address, payload hash, or domain seen across multiple
		// machines is one cross-host XDR incident.
		for _, p := range s.Peers {
			if peer := CanonicalPeer(p); peer != "" {
				link(linkKey{kind: 'n', value: peer}, i)
			}
		}
		for _, h := range s.FileHashes {
			if dig := CanonicalHash(h); dig != "" {
				link(linkKey{kind: 'h', value: dig}, i)
			}
		}
		for _, d := range s.Domains {
			if dom := CanonicalDomain(d); dom != "" {
				link(linkKey{kind: 'd', value: dom}, i)
			}
		}
	}
	groups := map[int][]Signal{}
	for i, s := range signals {
		r := u.find(i)
		groups[r] = append(groups[r], s)
	}
	grouped := make([][]Signal, 0, len(groups))
	for _, g := range groups {
		grouped = append(grouped, g)
	}
	out := make([]Incident, len(grouped))
	parallel.For(len(grouped), 0, func(i int) { out[i] = incident(grouped[i]) })
	sort.Slice(out, func(i, j int) bool {
		if out[i].Confirmed != out[j].Confirmed {
			return out[i].Confirmed
		}
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func incident(sigs []Signal) Incident {
	sort.SliceStable(sigs, func(i, j int) bool { return sigs[i].Class < sigs[j].Class })
	inc := Incident{Signals: sigs}
	files, pids, layers, techs := map[string]bool{}, map[int]bool{}, map[Layer]bool{}, map[string]bool{}
	peers, hosts, fileHashes, domains := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	processes := map[string]bool{}
	live, definitive := "", ""
	for _, s := range sigs {
		inc.Score += s.Score
		layers[s.Layer] = true
		for _, t := range strings.Split(s.Technique, ",") {
			if t != "" {
				techs[t] = true
			}
		}
		if s.PID > 0 {
			pids[s.PID] = true
			if s.Host == "" && s.StartTicks != 0 {
				processes[fmt.Sprintf("%d:%d", s.PID, s.StartTicks)] = true
			}
		}
		for _, f := range s.Files {
			files[f] = true
		}
		for _, h := range s.FileHashes {
			if dig := CanonicalHash(h); dig != "" {
				fileHashes[dig] = true
			}
		}
		for _, d := range s.Domains {
			if dom := CanonicalDomain(d); dom != "" {
				domains[dom] = true
			}
		}
		for _, p := range s.Peers {
			if peer := CanonicalPeer(p); peer != "" {
				peers[peer] = true
			}
		}
		if s.Host != "" {
			hosts[s.Host] = true
		}
		// Remote Live/Definitive claims only count when their score meets the
		// corroboration bar (preventing low-score/informational remote events
		// from spoofing confirmation while keeping peer CAU incidents intact).
		if !s.Advisory && (s.Host == "" || s.Score >= minCorroboratingScore) && s.Live && live == "" {
			live = s.Class
		}
		if !s.Advisory && (s.Host == "" || s.Score >= minCorroboratingScore) && s.Definitive && definitive == "" {
			definitive = s.Class
		}
	}
	inc.Files = keys(files)
	inc.FileHashes = keys(fileHashes)
	inc.Domains = keys(domains)
	inc.Peers = keys(peers)
	inc.Techniques = keys(techs)
	// Hosts is named only when telemetry from elsewhere is part of the incident:
	// for a purely local one there is nothing to say.
	if len(hosts) > 0 {
		inc.Hosts = keys(hosts)
	}
	for p := range pids {
		inc.PIDs = append(inc.PIDs, p)
	}
	sort.Ints(inc.PIDs)
	for l := range layers {
		inc.Layers = append(inc.Layers, l)
	}
	sort.Slice(inc.Layers, func(i, j int) bool { return inc.Layers[i] < inc.Layers[j] })

	// inc.Layers names every layer in the incident, for the report. The count
	// that confirms it is the agreeing one, below: a sensor somewhere else
	// reporting an informational or unknown severity is not a second opinion
	// about this host.
	agreeing := agreeingLayers(sigs)
	switch {
	case live != "":
		inc.Confirmed, inc.Why = true, "live attack state: "+live
	case len(agreeing) >= 2:
		inc.Confirmed, inc.Why = true, fmt.Sprintf("%d independent layers agree", len(agreeing))
	case definitive != "":
		inc.Confirmed, inc.Why = true, "known-bad content: "+definitive
	default:
		inc.Why = "one layer, no live state: alert only, needs a human or a second layer"
	}

	h := sha256.New()
	keyed := false
	for _, s := range sigs {
		if s.Advisory {
			fmt.Fprintln(h, "a", s.Class, s.Detail)
			keyed = true
		}
	}
	for _, k := range inc.Hosts {
		fmt.Fprintln(h, "h", k)
		keyed = true
	}
	for _, k := range inc.Files {
		fmt.Fprintln(h, "f", k)
		keyed = true
	}
	for _, k := range inc.FileHashes {
		fmt.Fprintln(h, "s", k)
		keyed = true
	}
	for _, k := range inc.Domains {
		fmt.Fprintln(h, "d", k)
		keyed = true
	}
	for _, p := range inc.PIDs {
		fmt.Fprintln(h, "p", p)
		keyed = true
	}
	for _, p := range keys(processes) {
		fmt.Fprintln(h, "t", p)
		keyed = true
	}
	for _, k := range inc.Peers {
		fmt.Fprintln(h, "n", k)
		keyed = true
	}
	if !keyed {
		// Keyless incidents (e.g. LayerSelf, LayerPackage, or LayerBehavior
		// without a file/PID/peer) hash their sorted signals so distinct
		// incidents do not collide on sha256("") == e3b0c44298fc1c14.
		for _, s := range sigs {
			fmt.Fprintln(h, "k", s.Layer, s.Class, s.Detail)
		}
	}
	inc.ID = hex.EncodeToString(h.Sum(nil))[:16]
	return inc
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (s Signal) evidenceLayer() Layer {
	if s.EvidenceLayer != "" {
		return s.EvidenceLayer
	}
	return s.Layer
}

// agreeingLayers is the set of layers whose evidence can stand on its own.
// Remote signals count when their score supports corroboration.
func agreeingLayers(sigs []Signal) map[Layer]bool {
	layers := map[Layer]bool{}
	for _, s := range sigs {
		if s.Advisory || s.Host != "" && s.Score < minCorroboratingScore {
			continue
		}
		layers[s.evidenceLayer()] = true
	}
	return layers
}

// Fingerprint changes when an incident gains evidence, so an incident already
// reported is raised again only when something new is known about it.
func (i Incident) Fingerprint() string {
	classes := make([]string, 0, len(i.Signals))
	for _, s := range i.Signals {
		classes = append(classes, string(s.Layer)+"/"+s.Class)
	}
	sort.Strings(classes)
	return i.ID + "|" + strings.Join(classes, ",")
}

// actsOnProcess is the layers that see a process as the kernel does.
func actsOnProcess(l Layer) bool {
	return l == LayerProcess || l == LayerKernel || l == LayerNetwork
}

// Quarantinable reports whether a flagged file may be moved by machine. Nothing
// under /etc may: a PAM stack, a sudoers fragment or a cron table is exactly what
// locks an operator out when it vanishes, and the file is the evidence. Those stay
// an alert for a human, however they were flagged.
//
// The path is judged after cleaning, because the store resolves it with
// filepath.Abs before it acts: "/tmp/../etc/cron.d/job" is a cron table, and
// rejecting only the spelled-out form would let that spelling keep the policy
// bypass. A relative path cannot be judged here at all — it names whatever
// directory the responder happens to be running in — so it is not quarantinable
// either.
func Quarantinable(path string) bool {
	if runtime.GOOS == "windows" && filepath.IsAbs(path) {
		return windowsQuarantinable(path)
	}
	if !strings.HasPrefix(path, "/") {
		return false
	}
	clean := filepath.Clean(path)
	if runtime.GOOS == "darwin" {
		clean = macNormalizeDataVolume(clean)
		for _, part := range strings.Split(clean, "/") {
			if strings.EqualFold(part, "LaunchAgents") || strings.EqualFold(part, "LaunchDaemons") {
				return false
			}
		}
	}
	if clean == "/etc" || strings.HasPrefix(clean, "/etc/") {
		return false
	}
	return Linkable(clean)
}

// Plan is what a confirmed incident permits. It is empty for an unconfirmed one.
type Plan struct {
	Stop       []int    `json:"stop,omitempty"`
	Quarantine []string `json:"quarantine,omitempty"`
	// Block are remote addresses the kernel may be asked to drop. They come only
	// from the network layer: a peer named in a script's text is a string, while
	// a peer the kernel reports is a connection that exists.
	Block []string `json:"block,omitempty"`
	// StopIdentities contains the Linux process identities that justified each stop.
	StopIdentities map[int][]ProcessIdentity `json:"-"`
}

type ProcessIdentity struct {
	StartTicks uint64
	Exe        string
}

// minCorroboratingScore is what a signal from elsewhere must score before it may
// corroborate a local one and so license a response on this host. The ingest
// scale maps OCSF's informational and unknown severities to 1: a peer host saying
// "something happened" is not evidence about this one, and it must never be what
// stops a process or blocks a peer. A medium finding (4) and above is.
const minCorroboratingScore = 4

// PlanFor decides what may be done. Only a file the content scanner itself
// flagged is quarantined: a persistence signal names a file too, but that file
// may be a cron table or a PAM stack, and the audit stays read-only on purpose
// because removing the line by machine destroys the evidence and can lock the
// operator out.
func PlanFor(inc Incident) Plan {
	var p Plan
	if !inc.Confirmed {
		return p
	}
	// A process may be stopped on its own live or exact evidence, or when some
	// other layer points at it. Sharing an incident is not enough: everything run by
	// one interpreter outside the system paths joins through that file, and a process
	// with only text against it must not be stopped for its neighbour's shell.
	namedFiles, namedPeers := map[string]bool{}, map[string]bool{}
	type processKey struct {
		pid        int
		startTicks uint64
	}
	layersOn := map[processKey]map[Layer]bool{}
	for _, s := range inc.Signals {
		if s.Advisory {
			continue
		}
		if s.Host == "" && actsOnProcess(s.Layer) {
			if s.PID > 0 {
				key := processKey{s.PID, s.StartTicks}
				if layersOn[key] == nil {
					layersOn[key] = map[Layer]bool{}
				}
				layersOn[key][s.evidenceLayer()] = true
			}
			continue
		}
		if s.Host == "" {
			for _, f := range s.Files {
				if Linkable(f) {
					namedFiles[f] = true
				}
			}
		} else if s.Score < minCorroboratingScore {
			// Telemetry from elsewhere corroborates only when it carries a real
			// score. An informational or unknown severity is a sensor saying
			// "something happened", which is not evidence about this host: it
			// joins the incident and is never what licenses acting on it.
			continue
		}
		for _, peer := range s.Peers {
			if peer := CanonicalPeer(peer); peer != "" {
				namedPeers[peer] = true
			}
		}
	}
	confirmedSubject := func(s Signal) bool {
		if s.Live || s.Definitive || len(layersOn[processKey{s.PID, s.StartTicks}]) >= 2 {
			return true
		}
		for _, f := range s.Files {
			if namedFiles[f] {
				return true
			}
		}
		return false
	}

	stop := map[int]bool{}
	quarantine := map[string]bool{}
	block := map[string]bool{}
	for _, s := range inc.Signals {
		// A signal observed somewhere else names a PID and a path on THAT host.
		// Acting on it here would stop an unrelated process and quarantine an
		// unrelated file, so a remote signal corroborates and never directs.
		if s.Host != "" || s.Advisory {
			continue
		}
		// The layers that read the kernel's own view of a process may ask for
		// it to be stopped: the process table, the exec guard, and the socket
		// tables, which attribute a connection to its holder through the same
		// /proc interfaces. A persistence or package signal names a file and no
		// running process, and a remote signal's PID belongs to another host.
		if actsOnProcess(s.Layer) {
			confirmed := confirmedSubject(s)
			peerConfirmed := false
			for _, raw := range s.Peers {
				peer := CanonicalPeer(raw)
				if peer == "" {
					continue
				}
				peerConfirmed = peerConfirmed || namedPeers[peer]
				if s.Layer == LayerNetwork && (confirmed || namedPeers[peer]) {
					block[peer] = true
				}
			}
			if s.PID > 0 && (confirmed || peerConfirmed) {
				stop[s.PID] = true
				if s.StartTicks != 0 {
					if p.StopIdentities == nil {
						p.StopIdentities = map[int][]ProcessIdentity{}
					}
					p.StopIdentities[s.PID] = append(p.StopIdentities[s.PID], ProcessIdentity{s.StartTicks, s.ProcessExe})
				}
			}
		}
		if s.Layer == LayerFile {
			for _, f := range s.Files {
				if Quarantinable(f) {
					quarantine[f] = true
				}
			}
		}
	}
	for pid := range stop {
		p.Stop = append(p.Stop, pid)
	}
	sort.Ints(p.Stop)
	p.Quarantine = keys(quarantine)
	if len(block) > 0 {
		p.Block = keys(block)
	}
	return p
}
