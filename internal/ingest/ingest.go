// Package ingest reads telemetry from somewhere other than this host and turns
// it into signals the correlator can join.
//
// This is what makes the engine cross-domain rather than host-only: a firewall
// that saw a peer, an IDS that saw a session, or another cau host that saw the
// same command-and-control address becomes one more source of evidence about an
// artefact this host also knows. The join happens on the peer address, which is
// the one identifier two machines can agree on — a PID and a path mean nothing
// off the host that produced them.
//
// Three shapes are read, all as JSON lines:
//
//   - A cau incident, either bare (`cau defend --format json`) or inside the
//     OCSF Detection Finding envelope the forwarder emits. Both carry the
//     incident verbatim, so another cau host's evidence arrives without being
//     flattened into a message string.
//   - An OCSF event from anything else. Severity becomes a score, the ATT&CK
//     objects become techniques, and the endpoint addresses become peers.
//   - A plain event: {"host","class","score","technique","detail","files",
//     "pid","peers"}, for a sensor or script with no format of its own.
//
// Two rules keep ingested evidence honest, and they are enforced here rather
// than left to the caller:
//
//   - Every signal is marked with the host it came from, never with this one.
//     An event whose source cannot be determined is attributed to the file it
//     was read from, so nothing from outside is ever mistaken for local state.
//     correlate.PlanFor then refuses to stop a process or quarantine a file on
//     a remote signal's word: it corroborates, it does not direct.
//   - Reading is append-only and bounded. A Reader remembers how far it got in
//     each file, re-reads nothing a sensor has already written, and takes at
//     most MaxEvents signals and MaxBytes per pass, so a sensor writing a
//     gigabyte of events cannot stall the defence. What a rotation or a
//     replacement puts under a name it already knows is new, and is read.
package ingest

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/s-b-repo/cau/internal/correlate"
	"github.com/s-b-repo/cau/internal/safefs"
)

// Defaults.
const (
	// DefaultMaxBytes is how much new telemetry one pass reads from one file.
	DefaultMaxBytes = 8 << 20
	// DefaultMaxEvents is how many signals one pass produces.
	DefaultMaxEvents = 4096
	// maxLineBytes bounds one line, so a file with no newlines cannot be read
	// into memory whole.
	maxLineBytes = 1 << 20
)

// UnknownHost is the source attributed to an event that names no host and came
// from no file. It is never empty, because an empty host means "this machine" to
// the correlator and would license a local response.
const UnknownHost = "unknown-sensor"

// Options configure parsing.
type Options struct {
	// Host is the source attributed to events that name none. Empty falls back
	// to the file's name, then to UnknownHost.
	Host string
	// MaxBytes is how much new data one pass reads from one file.
	MaxBytes int64
	// MaxEvents is how many signals one pass produces.
	MaxEvents int
	// MaxAge drops events older than this, so a file left behind by an old
	// sensor does not keep raising the same incident. 0 keeps everything.
	MaxAge time.Duration
	// Now overrides the clock (for tests).
	Now time.Time
}

func (o Options) now() time.Time {
	if o.Now.IsZero() {
		return time.Now()
	}
	return o.Now
}

func (o Options) maxBytes() int64 {
	if o.MaxBytes <= 0 {
		return DefaultMaxBytes
	}
	return o.MaxBytes
}

func (o Options) maxEvents() int {
	if o.MaxEvents <= 0 {
		return DefaultMaxEvents
	}
	return o.MaxEvents
}

// ParseLine reads one JSON line. It returns every signal the line carries: an
// incident envelope holds several, a plain event holds one. A line that is not
// JSON, or carries nothing recognisable, returns no signals and no error — a
// telemetry file with a header or a blank line is normal, and refusing the whole
// file over one line would lose the rest.
func ParseLine(data []byte, opts Options) ([]correlate.Signal, error) {
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return nil, nil
	}
	host := opts.Host
	if host == "" {
		host = UnknownHost
	}
	// Support CEF/Syslog lines (e.g. "<134>CEF:0|Vendor|Product|..." or "CEF:0|...").
	if data[0] != '{' {
		if idx := bytes.Index(data, []byte("CEF:0|")); idx >= 0 {
			return fromCEF(string(data[idx:]), host)
		}
		return nil, nil
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("not JSON: %w", err)
	}
	// An event older than the window is dropped here rather than in the caller:
	// a telemetry file left behind by a sensor that stopped weeks ago would
	// otherwise raise its last incident again every time a daemon restarts.
	if opts.MaxAge > 0 {
		if ts, ok := eventTime(doc["time"]); ok && opts.now().Sub(ts) > opts.MaxAge {
			return nil, nil
		}
		if ts, ok := eventTime(doc["timestamp"]); ok && opts.now().Sub(ts) > opts.MaxAge {
			return nil, nil
		}
	}

	// A cau incident, bare or inside the OCSF envelope the forwarder emits.
	if raw, ok := doc["incident"]; ok {
		return fromIncident(raw, host, "")
	}
	if raw, ok := doc["unmapped"]; ok {
		var un struct {
			Incident  json.RawMessage `json:"incident"`
			AgentHost string          `json:"agent_host"`
		}
		if err := json.Unmarshal(raw, &un); err == nil && len(un.Incident) > 0 {
			if un.AgentHost != "" {
				host = un.AgentHost
			}
			return fromIncident(un.Incident, host, "")
		}
	}
	if _, ok := doc["class_uid"]; ok {
		return fromOCSF(data, host)
	}
	if _, ok := doc["event_type"]; ok {
		if _, hasAlert := doc["alert"]; hasAlert {
			return fromSuricataEVE(data, host)
		}
	}
	if _, hasRule := doc["rule"]; hasRule {
		if _, hasPrio := doc["priority"]; hasPrio {
			return fromFalco(data, host)
		}
	}
	return fromPlain(data, host)
}

// fromIncident reads another host's correlated incident. Its signals are taken
// as they are — class, score, technique, detail, peers — and re-marked as
// evidence from elsewhere. Nothing is re-scored: a peer host's engine is this
// engine, and silently halving its numbers would make a fleet disagree with
// itself.
func fromIncident(raw json.RawMessage, host, _ string) ([]correlate.Signal, error) {
	var inc correlate.Incident
	if err := json.Unmarshal(raw, &inc); err != nil {
		return nil, fmt.Errorf("reading an incident: %w", err)
	}
	out := make([]correlate.Signal, 0, len(inc.Signals))
	for _, s := range inc.Signals {
		s.Host = firstNonEmpty(s.Host, host)
		// The original layer is kept in the class, so an analyst can still see
		// that it was a process signal, while the layer itself says plainly that
		// the evidence is not from here.
		if s.Layer != "" && s.Layer != correlate.LayerExternal {
			s.Class = string(s.Layer) + "/" + s.Class
		}
		s.Layer = correlate.LayerExternal
		s.EvidenceLayer = ""
		if len(s.Peers) == 0 {
			s.Peers = inc.Peers
		}
		if len(s.FileHashes) == 0 {
			s.FileHashes = inc.FileHashes
		}
		if len(s.Domains) == 0 {
			s.Domains = inc.Domains
		}
		out = append(out, s)
	}
	if len(out) == 0 && inc.ID != "" {
		out = append(out, correlate.Signal{
			Layer: correlate.LayerExternal, Class: "external.incident", Score: inc.Score,
			Technique: strings.Join(inc.Techniques, ","), Detail: inc.Why,
			Files: inc.Files, Peers: inc.Peers, Host: host,
		})
	}
	return out, nil
}

// ocsfSeverity maps OCSF's severity to this engine's scale. The two meet at the
// point both call "act on this": a High OCSF finding scores what a corroborated
// local signal scores, and a Critical one scores what definitive evidence does.
func ocsfSeverity(id int, name string) int {
	switch strings.ToLower(name) {
	case "critical", "fatal":
		return 9
	case "high":
		return 7
	case "medium":
		return 4
	case "low":
		return 2
	case "informational", "info":
		return 1
	}
	switch id {
	case 6, 5:
		return 9
	case 4:
		return 7
	case 3:
		return 4
	case 2:
		return 2
	}
	return 1
}

// fromOCSF reads an OCSF event from another product.
func fromOCSF(data []byte, host string) ([]correlate.Signal, error) {
	var ev struct {
		ClassName   string `json:"class_name"`
		Message     string `json:"message"`
		Severity    string `json:"severity"`
		SeverityID  int    `json:"severity_id"`
		IsAlert     *bool  `json:"is_alert"`
		Time        int64  `json:"time"`
		FindingInfo struct {
			Title   string `json:"title"`
			Desc    string `json:"desc"`
			Attacks []struct {
				Technique struct {
					UID string `json:"uid"`
				} `json:"technique"`
			} `json:"attacks"`
		} `json:"finding_info"`
		Device struct {
			Hostname string `json:"hostname"`
			Name     string `json:"name"`
		} `json:"device"`
		Metadata struct {
			Product struct {
				Name string `json:"name"`
			} `json:"product"`
		} `json:"metadata"`
		SrcEndpoint struct {
			IP       string `json:"ip"`
			Hostname string `json:"hostname"`
		} `json:"src_endpoint"`
		DstEndpoint struct {
			IP string `json:"ip"`
		} `json:"dst_endpoint"`
		Process struct {
			PID  int `json:"pid"`
			File struct {
				Path string `json:"path"`
			} `json:"file"`
		} `json:"process"`
		File struct {
			Path   string `json:"path"`
			Hashes []struct {
				Algorithm string `json:"algorithm"`
				Value     string `json:"value"`
			} `json:"hashes"`
		} `json:"file"`
		Evidences []struct {
			File struct {
				Path   string `json:"path"`
				Hashes []struct {
					Algorithm string `json:"algorithm"`
					Value     string `json:"value"`
				} `json:"hashes"`
			} `json:"file"`
			DstEndpoint struct {
				IP       string `json:"ip"`
				Hostname string `json:"hostname"`
			} `json:"dst_endpoint"`
			SrcEndpoint struct {
				IP string `json:"ip"`
			} `json:"src_endpoint"`
		} `json:"evidences"`
		Observables []struct {
			Name  string `json:"name"`
			Type  string `json:"type"`
			Value string `json:"value"`
		} `json:"observables"`
	}
	if err := json.Unmarshal(data, &ev); err != nil {
		return nil, fmt.Errorf("reading an OCSF event: %w", err)
	}
	detail := firstNonEmpty(ev.Message, ev.FindingInfo.Title, ev.FindingInfo.Desc)
	if detail == "" {
		return nil, nil
	}
	var techs []string
	for _, a := range ev.FindingInfo.Attacks {
		if a.Technique.UID != "" {
			techs = append(techs, a.Technique.UID)
		}
	}
	seenPeer, seenFile, seenHash, seenDom := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	var peers, files, hashes, domains []string
	addPeer := func(p string) {
		if c := correlate.CanonicalPeer(p); c != "" && !seenPeer[c] {
			seenPeer[c] = true
			peers = append(peers, c)
		}
	}
	addFile := func(f string) {
		if f != "" && correlate.Linkable(f) && !seenFile[f] {
			seenFile[f] = true
			files = append(files, f)
		}
	}
	addHash := func(h string) {
		if c := correlate.CanonicalHash(h); c != "" && !seenHash[c] {
			seenHash[c] = true
			hashes = append(hashes, c)
		}
	}
	addDom := func(d string) {
		if c := correlate.CanonicalDomain(d); c != "" && !seenDom[c] {
			seenDom[c] = true
			domains = append(domains, c)
		}
	}
	addPeer(ev.SrcEndpoint.IP)
	addPeer(ev.DstEndpoint.IP)
	addFile(ev.File.Path)
	addFile(ev.Process.File.Path)
	for _, h := range ev.File.Hashes {
		addHash(h.Value)
	}
	for _, e := range ev.Evidences {
		addFile(e.File.Path)
		for _, h := range e.File.Hashes {
			addHash(h.Value)
		}
		addPeer(e.DstEndpoint.IP)
		addPeer(e.SrcEndpoint.IP)
		addDom(e.DstEndpoint.Hostname)
	}
	for _, o := range ev.Observables {
		addPeer(o.Value)
		addHash(o.Value)
		if strings.Contains(strings.ToLower(o.Type+o.Name), "domain") || strings.Contains(strings.ToLower(o.Type+o.Name), "host") {
			addDom(o.Value)
		}
	}
	product := ev.Metadata.Product.Name
	if product == "" {
		product = "ocsf"
	}
	class := "external." + slug(product)
	if ev.ClassName != "" {
		class += "." + slug(ev.ClassName)
	}
	score := ocsfSeverity(ev.SeverityID, ev.Severity)
	// is_alert is the producer's own word on whether the event is an alert at
	// all. A producer that says it is not — a session record, an enrichment, a
	// heartbeat — has described telemetry, not a finding, whatever its severity
	// field says, so it scores as informational: it still joins the incident
	// for an analyst, and it is never a second opinion this host may act on. A
	// producer that leaves the field out has said nothing either way, and the
	// severity it did state is taken at face value.
	if ev.IsAlert != nil && !*ev.IsAlert {
		score = 1
	}
	return []correlate.Signal{{
		Layer: correlate.LayerExternal, Class: class,
		Score:     score,
		Technique: strings.Join(techs, ","),
		Detail:    detail,
		Files:     files, FileHashes: hashes, Domains: domains, Peers: peers,
		// The PID belongs to the reporting host, and PlanFor refuses to act on a
		// remote signal, so carrying it is a help to an analyst and a risk to
		// nobody.
		PID:  ev.Process.PID,
		Host: firstNonEmpty(ev.Device.Hostname, ev.Device.Name, ev.SrcEndpoint.Hostname, host),
	}}, nil
}

// fromSuricataEVE parses Suricata eve.json alert records into LayerExternal signals.
func fromSuricataEVE(data []byte, host string) ([]correlate.Signal, error) {
	var ev struct {
		Host   string `json:"host"`
		SrcIP  string `json:"src_ip"`
		DestIP string `json:"dest_ip"`
		Alert  struct {
			Signature string `json:"signature"`
			Category  string `json:"category"`
			Severity  int    `json:"severity"` // 1=High, 2=Medium, 3=Low
		} `json:"alert"`
		DNS struct {
			RRName string `json:"rrname"`
		} `json:"dns"`
		TLS struct {
			SNI string `json:"sni"`
		} `json:"tls"`
		HTTP struct {
			Hostname string `json:"hostname"`
		} `json:"http"`
	}
	if err := json.Unmarshal(data, &ev); err != nil {
		return nil, fmt.Errorf("reading Suricata EVE event: %w", err)
	}
	if ev.Alert.Signature == "" {
		return nil, nil
	}
	score := 4
	switch ev.Alert.Severity {
	case 1:
		score = 7
	case 2:
		score = 4
	case 3:
		score = 2
	}
	var peers []string
	for _, p := range []string{ev.SrcIP, ev.DestIP} {
		if c := correlate.CanonicalPeer(p); c != "" {
			peers = append(peers, c)
		}
	}
	var domains []string
	for _, d := range []string{ev.DNS.RRName, ev.TLS.SNI, ev.HTTP.Hostname} {
		if c := correlate.CanonicalDomain(d); c != "" {
			domains = append(domains, c)
		}
	}
	cls := "external.suricata.alert"
	if ev.Alert.Category != "" {
		cls += "." + slug(ev.Alert.Category)
	}
	return []correlate.Signal{{
		Layer:   correlate.LayerExternal,
		Class:   cls,
		Score:   score,
		Detail:  ev.Alert.Signature,
		Peers:   peers,
		Domains: domains,
		Host:    firstNonEmpty(ev.Host, host),
	}}, nil
}

// fromFalco parses Falco JSON alert records into LayerExternal signals.
func fromFalco(data []byte, host string) ([]correlate.Signal, error) {
	var ev struct {
		Hostname     string         `json:"hostname"`
		Rule         string         `json:"rule"`
		Priority     string         `json:"priority"`
		Output       string         `json:"output"`
		Tags         []string       `json:"tags"`
		OutputFields map[string]any `json:"output_fields"`
	}
	if err := json.Unmarshal(data, &ev); err != nil {
		return nil, fmt.Errorf("reading Falco event: %w", err)
	}
	if ev.Rule == "" {
		return nil, nil
	}
	score := 4
	switch strings.ToLower(strings.TrimSpace(ev.Priority)) {
	case "emergency", "alert", "critical":
		score = 9
	case "error":
		score = 7
	case "warning":
		score = 4
	case "notice":
		score = 2
	case "informational", "info", "debug":
		score = 1
	}
	var peers, files []string
	var pid int
	for k, v := range ev.OutputFields {
		switch k {
		case "fd.rip", "fd.sip", "fd.cip":
			if s, ok := v.(string); ok {
				if c := correlate.CanonicalPeer(s); c != "" {
					peers = append(peers, c)
				}
			}
		case "fd.name", "proc.exepath":
			if s, ok := v.(string); ok && correlate.Linkable(s) {
				files = append(files, s)
			}
		case "proc.pid":
			if f, ok := v.(float64); ok && f >= 1 && f <= math.MaxInt32 {
				pid = int(f)
			}
		}
	}
	return []correlate.Signal{{
		Layer:  correlate.LayerExternal,
		Class:  "external.falco." + slug(ev.Rule),
		Score:  score,
		Detail: firstNonEmpty(ev.Output, ev.Rule),
		Files:  files,
		Peers:  peers,
		PID:    pid,
		Host:   firstNonEmpty(ev.Hostname, host),
	}}, nil
}

// fromCEF parses Common Event Format lines ("CEF:0|Vendor|Product|Ver|SigID|Name|Sev|Ext").
func fromCEF(line, host string) ([]correlate.Signal, error) {
	parts := strings.SplitN(line, "|", 8)
	if len(parts) < 8 || parts[0] != "CEF:0" {
		return nil, nil
	}
	product := firstNonEmpty(parts[2], parts[1], "cef")
	name := strings.TrimSpace(parts[5])
	if name == "" {
		name = strings.TrimSpace(parts[4])
	}
	if name == "" {
		return nil, nil
	}
	score := 4
	sev := strings.ToLower(strings.TrimSpace(parts[6]))
	switch sev {
	case "9", "10", "very-high", "critical":
		score = 9
	case "7", "8", "high":
		score = 7
	case "4", "5", "6", "medium":
		score = 4
	case "1", "2", "3", "low":
		score = 2
	case "0", "unknown":
		score = 1
	}
	var peers, files, hashes, domains []string
	evHost := ""
	for _, tok := range strings.Fields(parts[7]) {
		k, v, ok := strings.Cut(tok, "=")
		if !ok || v == "" {
			continue
		}
		switch k {
		case "dst", "src":
			if c := correlate.CanonicalPeer(v); c != "" {
				peers = append(peers, c)
			}
		case "filePath", "fname":
			if correlate.Linkable(v) {
				files = append(files, v)
			}
		case "fileHash":
			if c := correlate.CanonicalHash(v); c != "" {
				hashes = append(hashes, c)
			}
		case "dhost":
			if c := correlate.CanonicalDomain(v); c != "" {
				domains = append(domains, c)
			}
		case "dvchost", "shost":
			if evHost == "" {
				evHost = v
			}
		}
	}
	return []correlate.Signal{{
		Layer:      correlate.LayerExternal,
		Class:      "external." + slug(product) + "." + slug(name),
		Score:      score,
		Detail:     name,
		Files:      files,
		FileHashes: hashes,
		Domains:    domains,
		Peers:      peers,
		Host:       firstNonEmpty(evHost, host),
	}}, nil
}

// plainEvent is the format for a sensor with no format of its own.
type plainEvent struct {
	Host       string   `json:"host"`
	Source     string   `json:"source"`
	Class      string   `json:"class"`
	Score      int      `json:"score"`
	Technique  string   `json:"technique"`
	Detail     string   `json:"detail"`
	Message    string   `json:"message"`
	File       string   `json:"file"`
	Files      []string `json:"files"`
	PID        int      `json:"pid"`
	Peer       string   `json:"peer"`
	Peers      []string `json:"peers"`
	Live       bool     `json:"live"`
	Definitive bool     `json:"definitive"`
	Advisory   bool     `json:"advisory"`
}

func fromPlain(data []byte, host string) ([]correlate.Signal, error) {
	var ev plainEvent
	if err := json.Unmarshal(data, &ev); err != nil {
		return nil, fmt.Errorf("reading an event: %w", err)
	}
	if ev.Class == "" {
		return nil, nil
	}
	files := ev.Files
	if ev.File != "" {
		files = append(files, ev.File)
	}
	peers := ev.Peers
	if ev.Peer != "" {
		peers = append(peers, ev.Peer)
	}
	keep := peers[:0]
	for _, p := range peers {
		if correlate.LinkablePeer(p) {
			keep = append(keep, p)
		}
	}
	score := ev.Score
	if score <= 0 {
		score = 4 // said without a number: enough to corroborate, never alone
	}
	class := ev.Class
	if !strings.HasPrefix(class, "external.") {
		class = "external." + class
	}
	return []correlate.Signal{{
		Layer: correlate.LayerExternal, Class: class, Score: score,
		Technique: ev.Technique, Detail: firstNonEmpty(ev.Detail, ev.Message),
		Files: files, Peers: keep, PID: ev.PID,
		// Remote plain events cannot self-certify Live or Definitive status.
		Live: false, Definitive: false, Advisory: ev.Advisory,
		Host: firstNonEmpty(ev.Host, ev.Source, host),
	}}, nil
}

// Reader reads new telemetry from a set of files or directories, remembering
// where it got to in each. It is safe for concurrent use.
type Reader struct {
	opts     Options
	mu       sync.Mutex
	files    map[string]fileCursor
	resumeAt string
}

type fileCursor struct {
	info      os.FileInfo
	offset    int64
	tail      string
	lineBytes int64
	skipping  bool
	pending   []correlate.Signal
}

// tailBytes is the size of the fingerprint window at the saved offset.
const tailBytes = 512

// NewReader returns a Reader that has seen nothing yet. Its first pass reads
// each file from the beginning; later passes continue at the saved offset.
func NewReader(opts Options) *Reader {
	return &Reader{opts: opts, files: map[string]fileCursor{}}
}

// Collect reads what is new in each path and returns the signals found, with a
// warning for every path that could not be read. A directory contributes its
// telemetry files one level deep. After hitting MaxEvents, start the next
// collection with the next path so one busy sensor cannot starve the others.
func (r *Reader) Collect(paths []string) ([]correlate.Signal, []string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	var out []correlate.Signal
	var warnings []string
	var files []string
	active := map[string]bool{}
	for _, path := range expand(paths, &warnings) {
		if !active[path] {
			active[path] = true
			files = append(files, path)
		}
	}
	// Some records produce more signals than fit in a pass. Keep delivering
	// those already-read signals even if the source has since been rotated out
	// of a requested directory.
	var rotated []string
	for path, cursor := range r.files {
		if active[path] {
			continue
		}
		if len(cursor.pending) > 0 {
			for _, root := range paths {
				if root == path || filepath.Clean(root) == filepath.Dir(path) {
					rotated = append(rotated, path)
					active[path] = true
					break
				}
			}
		}
		if !active[path] {
			delete(r.files, path)
		}
	}
	sort.Strings(rotated)
	files = append(files, rotated...)
	start := 0
	for i, path := range files {
		if path == r.resumeAt {
			start = i
			break
		}
	}
	r.resumeAt = ""
	limit := r.opts.maxEvents()
	for n := range files {
		i := (start + n) % len(files)
		signals, warn, more := r.readFile(files[i], limit-len(out))
		out = append(out, signals...)
		warnings = append(warnings, warn...)
		if len(out) == limit {
			if more || n+1 < len(files) {
				r.resumeAt = files[(i+1)%len(files)]
				warnings = append(warnings, fmt.Sprintf("ingest stopped at %d events this pass; reading continues on later passes", limit))
			}
			break
		}
	}
	return out, warnings
}

// withinDir reports whether target (both already EvalSymlinks-resolved) is
// dir itself or lives underneath it.
func withinDir(dir, target string) bool {
	if target == dir {
		return true
	}
	return strings.HasPrefix(target, dir+string(os.PathSeparator))
}

func expand(paths []string, warnings *[]string) []string {
	var out []string
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			*warnings = append(*warnings, fmt.Sprintf("ingest %s: %v", p, err))
			continue
		}
		if !st.IsDir() {
			// A path named outright is read whatever it is: safefs refuses a
			// FIFO or a device at open and the warning names it, which is more
			// useful than silently ignoring what the operator asked for.
			out = append(out, p)
			continue
		}
		entries, err := os.ReadDir(p)
		if err != nil {
			*warnings = append(*warnings, fmt.Sprintf("ingest %s: %v", p, err))
			continue
		}
		var files []string
		for _, e := range entries {
			switch strings.ToLower(filepath.Ext(e.Name())) {
			case ".json", ".jsonl", ".log", ".ndjson":
			default:
				continue
			}
			// Only regular files are queued. A directory, a FIFO, a device or a
			// socket with a telemetry name is reported once and skipped: this is
			// the message, while safefs at open is the guarantee, because a stat
			// here and an open later are two different files on a directory
			// somebody else can write to.
			//
			// One rescue is made: a symlink whose target is a regular file
			// INSIDE the expanded directory (both sides resolved with
			// EvalSymlinks, so "..", symlinked parents and chains cannot
			// smuggle the target out). A symlink to anywhere outside p is
			// skipped with a warning naming that containment failure, so a
			// telemetry directory cannot silently ingest a file the
			// operator never pointed at.
			full := filepath.Join(p, e.Name())
			if !e.Type().IsRegular() {
				fi, err := os.Stat(full)
				if err != nil || !fi.Mode().IsRegular() {
					*warnings = append(*warnings, fmt.Sprintf("ingest %s: skipped, not a regular file (%s)",
						full, e.Type().String()))
					continue
				}
				if e.Type()&os.ModeSymlink != 0 {
					dirResolved, derr := filepath.EvalSymlinks(p)
					targetResolved, terr := filepath.EvalSymlinks(full)
					if derr != nil || terr != nil || !withinDir(dirResolved, targetResolved) {
						*warnings = append(*warnings, fmt.Sprintf("ingest %s: skipped, symlink target outside the ingested directory", full))
						continue
					}
				}
			}
			files = append(files, full)
		}
		sort.Strings(files)
		out = append(out, files...)
	}
	return out
}

// readFile reads the newly appended region of one file within this pass's
// budgets. Its caller holds the reader lock from open through cursor update.
func (r *Reader) readFile(path string, budget int) ([]correlate.Signal, []string, bool) {
	cursor := r.files[path]
	n := min(budget, len(cursor.pending))
	out := append([]correlate.Signal(nil), cursor.pending[:n]...)
	clear(cursor.pending[:n])
	cursor.pending = cursor.pending[n:]
	if len(cursor.pending) == 0 {
		cursor.pending = nil
	}
	defer func() { r.files[path] = cursor }()

	// Finish delivering signals from the last complete record even if its
	// source file was rotated between passes.
	if len(out) == budget {
		return out, nil, true
	}

	f, st, err := safefs.Open(path)
	if err != nil {
		return out, []string{fmt.Sprintf("ingest %s: %v", path, err)}, false
	}
	defer f.Close()
	var warnings []string
	warn := func(format string, args ...any) {
		warnings = append(warnings, fmt.Sprintf("ingest %s: %s", path, fmt.Sprintf(format, args...)))
	}
	if cursor.info == nil && st.Mode().Perm()&0o002 != 0 {
		warn("telemetry file is world-writable (mode %04o): untrusted local users could inject corroborating events", st.Mode().Perm())
	}

	if cursor.info == nil || !os.SameFile(cursor.info, st) || st.Size() < cursor.offset ||
		(cursor.offset > 0 && (cursor.tail == "" || cursor.tail != tailDigest(f, cursor.offset))) {
		cursor = fileCursor{}
	}
	available := st.Size() - cursor.offset
	if available == 0 {
		return out, nil, false
	}

	opts := r.opts
	if opts.Host == "" {
		opts.Host = hostFromPath(path)
	}
	window := min(available, opts.maxBytes())
	reader := bufio.NewReaderSize(io.NewSectionReader(f, cursor.offset, window), 32<<10)
	for len(out) < budget {
		chunk, err := reader.ReadSlice('\n')
		if len(chunk) == 0 {
			if err != nil && !errors.Is(err, io.EOF) {
				warn("%v", err)
			}
			break
		}
		start := cursor.offset - cursor.lineBytes
		cursor.offset += int64(len(chunk))
		cursor.lineBytes += int64(len(chunk))
		payloadBytes := cursor.lineBytes
		if err == nil {
			payloadBytes-- // exclude the newline from the record size limit
		}
		if !cursor.skipping && payloadBytes > maxLineBytes {
			warn("record over %d bytes skipped", maxLineBytes)
			cursor.skipping = true
		}
		if err != nil {
			if errors.Is(err, bufio.ErrBufferFull) {
				continue
			}
			if !errors.Is(err, io.EOF) {
				warn("%v", err)
			}
			break
		}

		// ReadSlice includes the delimiter. Parse only complete lines and
		// remember byte positions verbatim, including CRLF line endings.
		line := chunk[:len(chunk)-1]
		skipping := cursor.skipping
		cursor.lineBytes, cursor.skipping = 0, false
		if skipping {
			continue
		}
		if int64(len(line)) != payloadBytes {
			// A line spanning buffer fills or passes is read back once, at
			// most maxLineBytes. Most records fit in the existing buffer.
			line = make([]byte, payloadBytes) // audit:ok bounded by maxLineBytes above
			if _, err := f.ReadAt(line, start); err != nil {
				warn("reading complete record: %v", err)
				cursor.offset = start
				break
			}
		}
		signals, err := ParseLine(line, opts)
		if err != nil {
			warn("%v", err)
			continue
		}
		n := min(len(signals), budget-len(out))
		out = append(out, signals[:n]...)
		if n < len(signals) {
			cursor.pending = append([]correlate.Signal(nil), signals[n:]...)
		}
	}
	cursor.info, cursor.tail = st, tailDigest(f, cursor.offset)
	moreBytes := cursor.offset < st.Size()
	if moreBytes && len(out) < budget && window < available {
		warn("reached the %d-byte pass limit; reading continues on the next pass", window)
	}
	return out, warnings, moreBytes || len(cursor.pending) > 0
}

// tailDigest fingerprints the consumed bytes nearest the cursor. An unreadable
// fingerprint forces a reread before trusting the cursor on the next pass.
func tailDigest(f *os.File, offset int64) string {
	n := min(tailBytes, offset)
	if n <= 0 {
		return ""
	}
	var buf [tailBytes]byte
	if _, err := f.ReadAt(buf[:n], offset-n); err != nil { // audit:ok the caller rejects an empty fingerprint and rereads the file
		return ""
	}
	sum := sha256.Sum256(buf[:n])
	return hex.EncodeToString(sum[:8])
}

// Rewind forgets how far reading got, so the next pass re-reads everything.
func (r *Reader) Rewind() {
	r.mu.Lock()
	defer r.mu.Unlock()
	clear(r.files)
	r.resumeAt = ""
}

// hostFromPath attributes an event to the file it came from, so a fleet that
// drops one file per host per directory needs no configuration at all.
func hostFromPath(path string) string {
	name := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	if name == "" {
		return UnknownHost
	}
	return name
}

// eventTime reads the timestamp an event carries: RFC 3339 as cau's own JSON
// lines write it, or milliseconds since the epoch as OCSF does.
func eventTime(raw json.RawMessage) (time.Time, bool) {
	if len(raw) == 0 {
		return time.Time{}, false
	}
	var str string
	if err := json.Unmarshal(raw, &str); err == nil {
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05Z0700", time.RFC1123Z} {
			if t, err := time.Parse(layout, str); err == nil {
				return t, true
			}
		}
		return time.Time{}, false
	}
	var ms int64
	if err := json.Unmarshal(raw, &ms); err != nil || ms <= 0 {
		return time.Time{}, false
	}
	// Seconds and milliseconds are both seen in the wild; anything below this
	// bound cannot be a millisecond timestamp of a date that has happened.
	if ms < 1e11 {
		return time.Unix(ms, 0).UTC(), true
	}
	return time.UnixMilli(ms).UTC(), true
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// slug makes a class component out of a product or class name.
func slug(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == ' ', r == '_', r == '-', r == '.', r == '/':
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-")
}
