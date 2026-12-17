// Package behavior is the sensor-side rule set for the host techniques: the
// things a process does to the *host* rather than to a file.
//
// The file detectors answer "is this file malicious". These answer "is
// something on this host arranging for the next file to be missed": an
// auditor library injected into every process, a fanotify listener that
// ignores the events it was given, a systemd generator that adds a unit at
// boot, a BPF program attached to the audit hooks.
//
// The benign anchor is provenance. A distribution package that ships an
// auditor, a fanotify watcher or a systemd generator is ordinary software, and
// the package database says so; the same thing dropped on the host by hand is
// not. Every inventory check here reconciles against it, and an inventory
// whose benign anchor cannot be read says so rather than calling everything
// suspicious.
package behavior

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/s-b-repo/cau/internal/provenance"
	"github.com/s-b-repo/cau/internal/safefs"
)

// The novel-technique ids this package reports. They are the plan's
// detection-first catalogue entries, not MITRE techniques: the behaviour is
// real and the mapping is not, and the ids say so.
const (
	// NovelAuditLibrary is the LD_AUDIT / LD_PRELOAD inventory (NOVEL-007).
	NovelAuditLibrary = "NOVEL-007"
	// NovelFanotify is the fanotify listener inventory (NOVEL-008).
	NovelFanotify = "NOVEL-008"
	// NovelGenerator is the systemd generator inventory (NOVEL-009).
	NovelGenerator = "NOVEL-009"
	// NovelBPFProgram is the in-kernel BPF program inventory (NOVEL-010).
	NovelBPFProgram = "NOVEL-010"
)

// Classes are the finding classes this package emits.
const (
	// ClassAuditLibrary is an auditor library loaded into processes that no
	// package owns.
	ClassAuditLibrary = "behavior.audit-library"
	// ClassFanotify is a fanotify listener that is not package-owned.
	ClassFanotify = "behavior.fanotify-listener"
	// ClassFanotifyMask is a fanotify listener that ignores events.
	ClassFanotifyMask = "behavior.fanotify-ignored-mask"
	// ClassGenerator is a systemd generator unit that no package owns.
	ClassGenerator = "behavior.systemd-generator"
	// ClassBPFProgram is a pinned BPF program that no package owns.
	ClassBPFProgram = "behavior.bpf-program"
	// ClassBPFUnpinned is a live unpinned BPF program/link held open via a
	// process file descriptor whose executable no package owns (T1014).
	ClassBPFUnpinned = "behavior.bpf-program.unpinned"
	// ClassSystemPreload is an unowned shared library configured globally in
	// /etc/ld.so.preload (T1574.006).
	ClassSystemPreload = "behavior.system-preload"
	// ClassKernelTainted indicates security-relevant kernel taint flags
	// (forced/out-of-tree/unsigned loadable module).
	ClassKernelTainted = "behavior.kernel.tainted"
	// ClassHiddenKernelModule is a live loadable kernel module present in
	// /sys/module (with a refcnt) yet absent from /proc/modules — the classic
	// LKM rootkit module-list unlinking discrepancy (T1014).
	ClassHiddenKernelModule = "behavior.rootkit.hidden-module"
	// ClassHiddenPID is a live task PID visible in cgroup.procs yet absent from
	// /proc directory enumeration — classic procfs/getdents rootkit hiding (T1014).
	ClassHiddenPID = "behavior.rootkit.hidden-pid"
)

// Finding is one observation about the host's behaviour.
type Finding struct {
	// Class is the stable identifier of the observation.
	Class string `json:"class"`
	// Score is how much the observation is worth. The inventory classes are
	// state, not proof: they score below the threshold on their own, because
	// a host administrator may legitimately install any of them.
	Score int `json:"score"`
	// Novel is the plan's technique id.
	Novel string `json:"novel,omitempty"`
	// Technique is the ATT&CK technique, when the behaviour maps to one.
	Technique string `json:"technique,omitempty"`
	// Detail says what was found.
	Detail string `json:"detail"`
	// Evidence names the thing found (a path, a process), never its content.
	Evidence string `json:"evidence,omitempty"`
	// Owner is the package that owns the thing, when one does.
	Owner string `json:"owner,omitempty"`
	// PID and StartTicks identify the process when the finding belongs to one.
	PID        int    `json:"pid,omitempty"`
	StartTicks uint64 `json:"start_ticks,omitempty"`
}

// Result is the outcome of the checks.
type Result struct {
	// Findings are the observations, strongest first.
	Findings []Finding `json:"findings,omitempty"`
	// Checked is how many processes and inventories were read.
	Checked int `json:"checked"`
	// Provenance says whether the benign anchor was available ("dpkg",
	// "pacman", or "" when there is no package database). Without it every
	// inventory check reports what it found and says the anchor was missing.
	Provenance string `json:"provenance,omitempty"`
	// Notes say what could not be read.
	Notes []string `json:"notes,omitempty"`
}

// generatorDirs are the directories a systemd generator is installed in.
//
// /usr/lib/systemd/system-generators is left out: it is owned by the systemd
// package, so everything in it is accounted for. The other two are where a
// generator that no package owns would be put, and where systemd reads it
// from at every boot.
var generatorDirs = []string{
	"etc/systemd/system-generators",
	"usr/local/lib/systemd/system-generators",
}

// noAnchor records, once, that the package database could not answer the
// question the inventories ask it, so a path that no package owns could not be
// told apart from a path the database never saw.
//
// The note matters more than the silence it replaces: without it the host
// looks clean because the checks had nothing to say, rather than because
// nothing was found.
func (r *Result) noAnchor() {
	const note = "the package database could not say whether a path is owned, so the inventories below have no benign anchor"
	for _, n := range r.Notes {
		if n == note {
			return
		}
	}
	r.Notes = append(r.Notes, note)
}

// Options configure the checks.
type Options struct {
	// ProcRoot overrides "/proc".
	ProcRoot string
	// Root overrides "/" for the other surfaces (the systemd generator
	// directory, the bpffs root).
	Root string
	// Resolver is the provenance resolver. When nil, one is built over Root.
	Resolver *provenance.Resolver
	// MaxProcesses caps how many processes are read.
	MaxProcesses int
}

// Defaults for the options.
const (
	defaultMaxProcesses = 4096
	// maxEnvironBytes bounds one process's environment block.
	maxEnvironBytes = 64 << 10
)

// Check runs the host-behaviour checks.
//
// The checks are read-only: they look at what the host is doing, and they
// never change it.
func Check(opts Options) *Result {
	if opts.ProcRoot == "" {
		opts.ProcRoot = "/proc"
	}
	if opts.Root == "" {
		opts.Root = "/"
	}
	if opts.MaxProcesses <= 0 {
		opts.MaxProcesses = defaultMaxProcesses
	}
	resolver := opts.Resolver
	if resolver == nil {
		resolver = provenance.New(opts.Root)
	}

	r := &Result{}
	r.Provenance = resolver.Manager()
	if r.Provenance == "" {
		r.Notes = append(r.Notes, "no package database was found: the inventories below have no benign anchor, so they report nothing")
	}

	procs := readProcesses(opts.ProcRoot, opts.MaxProcesses, r)
	r.Checked = len(procs)

	// ── the auditor-library inventory (NOVEL-007) ──
	for _, p := range procs {
		for _, env := range p.environment {
			name, value, ok := strings.Cut(env, "=")
			if !ok {
				continue
			}
			switch name {
			case "LD_AUDIT", "LD_PRELOAD":
			default:
				continue
			}
			// glibc ld.so accepts both colons and spaces as separators in LD_PRELOAD/LD_AUDIT.
			for _, so := range strings.FieldsFunc(value, func(r rune) bool { return r == ':' || r == ' ' || r == '\t' }) {
				so = strings.TrimSpace(so)
				if so == "" {
					continue
				}
				owner, known := ownerOf(resolver, so)
				if owner != "" {
					// A package that ships the auditor is ordinary
					// software; the package database is the anchor.
					continue
				}
				if !known {
					r.noAnchor()
					continue
				}
				ev := so
				if p.exe != "" && p.exe != so {
					ev = p.exe + " " + so
				}
				r.Findings = append(r.Findings, Finding{
					Class:      ClassAuditLibrary,
					Score:      4,
					Novel:      NovelAuditLibrary,
					Technique:  "T1574.006",
					Detail:     name + " loads a library no package owns: " + so,
					Evidence:   ev,
					PID:        p.pid,
					StartTicks: p.startTicks,
				})
			}
		}
	}

	// ── /etc/ld.so.preload global injector (NOVEL-007) ──
	if data, err := safefs.ReadFile(filepath.Join(opts.Root, "etc/ld.so.preload"), 64<<10); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if idx := strings.IndexByte(line, '#'); idx >= 0 {
				line = line[:idx]
			}
			for _, so := range strings.Fields(line) {
				owner, known := ownerOf(resolver, so)
				if owner != "" {
					continue
				}
				if !known {
					r.noAnchor()
					continue
				}
				r.Findings = append(r.Findings, Finding{
					Class:     ClassSystemPreload,
					Score:     7,
					Novel:     NovelAuditLibrary,
					Technique: "T1574.006",
					Detail:    "/etc/ld.so.preload injects a library no package owns into every dynamic binary: " + so,
					Evidence:  "/etc/ld.so.preload " + so,
				})
			}
		}
	}

	// ── the fanotify inventory (NOVEL-008) ──
	for _, p := range procs {
		for _, fan := range p.fanotify {
			owner, known := ownerOf(resolver, p.exe)
			if owner != "" {
				continue
			}
			if !known {
				r.noAnchor()
				continue
			}
			r.Findings = append(r.Findings, Finding{
				Class:      ClassFanotify,
				Score:      4,
				Novel:      NovelFanotify,
				Detail:     "a fanotify listener no package owns is watching the filesystem",
				Evidence:   p.exe,
				PID:        p.pid,
				StartTicks: p.startTicks,
			})
			if mask := suppressedEvents(fan.ignored); mask != "" {
				r.Findings = append(r.Findings, Finding{
					Class:      ClassFanotifyMask,
					Score:      6,
					Novel:      NovelFanotify,
					Detail:     "the fanotify listener suppresses events it was asked not to miss (" + mask + ")",
					Evidence:   p.exe,
					PID:        p.pid,
					StartTicks: p.startTicks,
				})
			}
		}
	}

	// ── unpinned live BPF program/link descriptors (NOVEL-010) ──
	for _, p := range procs {
		if len(p.bpfFDs) == 0 {
			continue
		}
		if filepath.Base(p.exe) == "cau-kernel" {
			continue
		}
		owner, known := ownerOf(resolver, p.exe)
		if owner != "" {
			continue
		}
		if !known {
			r.noAnchor()
			continue
		}
		r.Findings = append(r.Findings, Finding{
			Class:      ClassBPFUnpinned,
			Score:      5,
			Novel:      NovelBPFProgram,
			Technique:  "T1014",
			Detail:     fmt.Sprintf("process pid %d (%s) holds %d unpinned BPF program/link descriptor(s) (%s) and no package owns its executable", p.pid, p.exe, len(p.bpfFDs), strings.Join(p.bpfFDs, ", ")),
			Evidence:   p.exe,
			PID:        p.pid,
			StartTicks: p.startTicks,
		})
	}

	// ── the systemd generator inventory (NOVEL-009) ──
	//
	// A generator is *installed* in one of the directories below. The
	// runtime directory (/run/systemd/generator) holds what systemd's own
	// generators produced at boot — every systemd host has entries there,
	// none of them is an installation, and the package database lists none
	// of them, so looking there reports the host's own systemd as an
	// unowned generator on every run.
	for _, dir := range generatorDirs {
		full := filepath.Join(opts.Root, dir)
		units, err := listDir(full)
		if err != nil {
			r.Notes = append(r.Notes, "the systemd generator directory "+full+" could not be read: "+err.Error())
			continue
		}
		for _, unit := range units {
			if strings.HasSuffix(unit, ".wants") || strings.HasSuffix(unit, ".requires") {
				continue
			}
			path := filepath.Join(full, unit)
			owner, known := ownerOf(resolver, path)
			if owner != "" {
				continue
			}
			if !known {
				r.noAnchor()
				continue
			}
			r.Findings = append(r.Findings, Finding{
				Class:    ClassGenerator,
				Score:    5,
				Novel:    NovelGenerator,
				Detail:   "a systemd generator unit no package owns is installed and adds itself at every boot",
				Evidence: path,
			})
		}
	}

	// ── the pinned BPF program inventory (NOVEL-010) ──
	programs, err := listBPFPins(filepath.Join(opts.Root, "sys/fs/bpf"))
	if err != nil {
		r.Notes = append(r.Notes, "the bpffs root could not be read: "+err.Error())
	}
	for _, path := range programs {
		owner, known := ownerOf(resolver, path)
		if owner != "" {
			continue
		}
		if !known {
			r.noAnchor()
			continue
		}
		r.Findings = append(r.Findings, Finding{
			Class:     ClassBPFProgram,
			Score:     5,
			Novel:     NovelBPFProgram,
			Technique: "T1014",
			Detail:    "a pinned BPF object no package owns is loaded into the kernel",
			Evidence:  path,
		})
	}

	// ── LKM rootkit hidden-module discrepancy (T1014) ──
	checkHiddenKernelModules(opts.ProcRoot, opts.Root, r)

	// ── security-relevant kernel taint bits (T1014) ──
	checkKernelTaint(opts.ProcRoot, r)

	// ── cgroup vs /proc hidden-PID discrepancy (T1014) ──
	checkHiddenPIDs(opts.ProcRoot, opts.Root, procs, r)

	sort.SliceStable(r.Findings, func(i, j int) bool {
		a, b := r.Findings[i], r.Findings[j]
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if a.Class != b.Class {
			return a.Class < b.Class
		}
		return a.Evidence < b.Evidence
	})
	return r
}

// procInfo is the little the checks need from one process.
type procInfo struct {
	pid        int
	startTicks uint64
	exe        string
	// environment is the process's environment block, NUL-separated.
	environment []string
	// fanotify is what the process's fanotify file descriptors say.
	fanotify []fanotifyInfo
	// bpfFDs lists unpinned bpf-prog / bpf-link descriptors held open by the process.
	bpfFDs []string
}

// fanotifyInfo is one fanotify file descriptor's masks.
type fanotifyInfo struct {
	// ignored is the union of the events the listener's marks asked not to
	// be told about.
	ignored uint64
	// marks is how many marks the group has.
	marks int
}

// readProcesses reads the process table for the checks.
func readProcesses(procRoot string, max int, r *Result) []procInfo {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		r.Notes = append(r.Notes, "the process table could not be read: "+err.Error())
		return nil
	}
	var out []procInfo
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil { // audit:ok the process table holds entries that are not PIDs; they are not processes
			continue
		}
		if len(out) >= max {
			r.Notes = append(r.Notes, fmt.Sprintf("more than %d processes; the rest were not read", max))
			break
		}
		out = append(out, readProcess(procRoot, pid))
	}
	return out
}

// readProcess reads one process's environment and fanotify descriptors.
//
// The environment belongs to the process that set it: it is read with the
// process's own permissions, so an unreadable one is unreadable rather than
// empty.
func readProcess(procRoot string, pid int) procInfo {
	p := procInfo{pid: pid}
	base := filepath.Join(procRoot, strconv.Itoa(pid))
	if link, err := os.Readlink(filepath.Join(base, "exe")); err == nil {
		// The kernel appends " (deleted)" to the link when the binary has
		// been unlinked. The package database lists the path without it,
		// so the suffix is trimmed before the lookup: a package-owned
		// binary that was replaced is still package-owned.
		p.exe = strings.TrimSuffix(link, " (deleted)")
	}
	if data, err := safefs.ReadFile(filepath.Join(base, "environ"), maxEnvironBytes); err == nil {
		if bytes.Contains(data, []byte("LD_AUDIT=")) || bytes.Contains(data, []byte("LD_PRELOAD=")) {
			for _, env := range strings.Split(string(data), "\x00") {
				if strings.HasPrefix(env, "LD_AUDIT=") || strings.HasPrefix(env, "LD_PRELOAD=") {
					p.environment = append(p.environment, env)
				}
			}
		}
	}
	if statData, err := safefs.ReadFile(filepath.Join(base, "stat"), 4<<10); err == nil {
		p.startTicks = parseStartTicks(string(statData))
	}
	p.fanotify, p.bpfFDs = readProcFDs(base)
	return p
}

func parseStartTicks(stat string) uint64 {
	i := strings.LastIndexByte(stat, ')')
	if i < 0 || i+2 >= len(stat) {
		return 0
	}
	fields := strings.Fields(stat[i+2:])
	// Field 22 of /proc/[pid]/stat is starttime; after ") " field 3 is index 0, so field 22 is index 19.
	if len(fields) <= 19 {
		return 0
	}
	v, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil { // audit:ok malformed starttime returns 0 (unparsed sentinel)
		return 0
	}
	return v
}

// readProcFDs inspects a process's open descriptors for fanotify listeners and
// unpinned BPF program/link descriptors (without calling SYS_BPF).
func readProcFDs(base string) ([]fanotifyInfo, []string) {
	fds, err := os.ReadDir(filepath.Join(base, "fd"))
	if err != nil { // audit:ok the process is gone or its descriptor table is unreadable: either way there is no listener to report
		return nil, nil
	}
	var out []fanotifyInfo
	var bpfFDs []string
	for _, fd := range fds {
		// On live /proc, every fd entry is a symlink whose target identifies
		// the descriptor type. Checking readlink skips opening fdinfo/* for
		// the 99.999% of descriptors that are regular files, pipes, or sockets.
		// Synthetic test fixtures using plain files return EINVAL and still
		// fall through to fdinfo.
		target, lerr := os.Readlink(filepath.Join(base, "fd", fd.Name()))
		if lerr == nil {
			switch target {
			case "anon_inode:[fanotify]":
			case "anon_inode:bpf-prog", "anon_inode:bpf-link", "anon_inode:[bpf-prog]", "anon_inode:[bpf-link]":
				if len(bpfFDs) < 8 {
					label := target
					if data, err := safefs.ReadFile(filepath.Join(base, "fdinfo", fd.Name()), 4<<10); err == nil {
						if detail := parseBPFFDInfo(string(data)); detail != "" {
							label = detail
						}
					}
					bpfFDs = append(bpfFDs, label)
				}
				continue
			default:
				continue
			}
		}
		data, err := safefs.ReadFile(filepath.Join(base, "fdinfo", fd.Name()), 8<<10)
		if err != nil { // audit:ok one descriptor that cannot be read is one descriptor with no fanotify line in it
			continue
		}
		info := fanotifyInfo{}
		isBPF := false
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "prog_type:") || strings.HasPrefix(line, "link_type:") {
				isBPF = true
			}
			mask, ok := parseFanotifyLine(line)
			if !ok {
				continue
			}
			info.ignored |= mask
			info.marks++
		}
		if info.marks > 0 {
			out = append(out, info)
		} else if isBPF && len(bpfFDs) < 8 {
			if detail := parseBPFFDInfo(string(data)); detail != "" {
				bpfFDs = append(bpfFDs, detail)
			}
		}
	}
	return out, bpfFDs
}

func parseBPFFDInfo(data string) string {
	var progType, progID, progTag, linkType string
	for _, line := range strings.Split(data, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "prog_type":
			progType = v
		case "prog_id":
			progID = v
		case "prog_tag":
			progTag = v
		case "link_type":
			linkType = v
		}
	}
	if progType != "" {
		return "bpf-prog(type=" + progType + ",id=" + progID + ",tag=" + progTag + ")"
	}
	if linkType != "" {
		return "bpf-link(type=" + linkType + ",prog_id=" + progID + ")"
	}
	return ""
}

// parseFanotifyLine reads one line of a fanotify fdinfo and returns the events
// the listener asked not to be told about, and whether the line was a fanotify
// line at all.
//
// The kernel has written this line in two shapes. Since Linux 4.19 it is
//
//	fanotify sdev:%x mflags:%x mask:%x ignored_mask:%x
//
// one line per mark, and the older shape was
//
//	fanotify: group=%x mask=%x mark=%x ignored=%x
//
// The engine parsed only the older one, so on every current kernel the
// fanotify inventory saw nothing at all: the check never fired, and the host
// it was written for was reported as having no listener.
func parseFanotifyLine(line string) (uint64, bool) {
	if !strings.HasPrefix(line, "fanotify") {
		return 0, false
	}
	rest := strings.TrimSpace(strings.TrimPrefix(line, "fanotify"))
	rest = strings.TrimPrefix(rest, ":")
	// The kernel writes the masks space separated; some kernels comma them,
	// so both are split.
	fields := strings.FieldsFunc(rest, func(r rune) bool {
		return r == ' ' || r == ',' || r == '\t'
	})
	for _, field := range fields {
		key, value, ok := strings.Cut(field, "=")
		if !ok {
			// The current shape separates the key and the value with a
			// colon: "ignored_mask:4000".
			key, value, ok = strings.Cut(field, ":")
			if !ok {
				continue
			}
		}
		switch key {
		case "ignored", "ign", "ignored_mask":
			n, err := strconv.ParseUint(value, 16, 64)
			if err != nil { // audit:ok a field that is not a hex mask is not the one being read, and the line says which one is
				continue
			}
			return n, true
		}
	}
	return 0, false
}

// fanotifyEvents names the event classes in a suppress mask, from
// include/uapi/linux/fanotify.h. A mark's ignore mask says which events the
// listener will not be told about.
var fanotifyEvents = []struct {
	bit  uint64
	name string
}{
	{0x00000001, "FAN_ACCESS"},
	{0x00000002, "FAN_MODIFY"},
	{0x00000004, "FAN_ATTRIB"},
	{0x00000008, "FAN_CLOSE_WRITE"},
	{0x00000010, "FAN_CLOSE_NOWRITE"},
	{0x00000020, "FAN_OPEN"},
	{0x00000040, "FAN_MOVED_FROM"},
	{0x00000080, "FAN_MOVED_TO"},
	{0x00000100, "FAN_CREATE"},
	{0x00000200, "FAN_DELETE"},
	{0x00000400, "FAN_DELETE_SELF"},
	{0x00000800, "FAN_MOVE_SELF"},
	{0x00004000, "FAN_Q_OVERFLOW"},
	{0x00010000, "FAN_OPEN_EXEC"},
	{0x00020000, "FAN_ACCESS_PERM"},
	{0x00040000, "FAN_OPEN_EXEC_PERM"},
	{0x00080000, "FAN_OPEN_PERM"},
	{0x00100000, "FAN_OPEN_BY_HANDLE_PERM"},
	{0x01000000, "FAN_ONDIR"},
	{0x02000000, "FAN_EVENT_ONCHILD"},
}

// fanotifySecurityEvents are the suppressions worth reporting.
//
// A mark's ignore mask is empty for an ordinary watcher, and a listener that
// does not want directory events is ordinary software. What is worth reporting
// is a listener that will not hear about the loss of its own queue: it can
// miss events without knowing it missed them.
// fanotifySecurityEvents are the suppressions worth reporting: queue overflow,
// execution/open permission gating, execution observation, and close-after-write.
var fanotifySecurityEvents = []uint64{
	0x00004000, // FAN_Q_OVERFLOW
	0x00040000, // FAN_OPEN_EXEC_PERM
	0x00080000, // FAN_OPEN_PERM
	0x00010000, // FAN_OPEN_EXEC
	0x00000008, // FAN_CLOSE_WRITE
}

// suppressedEvents names the event classes a listener asked not to be told
// about that matter, or returns "" when it suppressed none that matter.
func suppressedEvents(mask uint64) string {
	if mask == 0 {
		return ""
	}
	var names []string
	for _, e := range fanotifyEvents {
		if mask&e.bit == 0 {
			continue
		}
		for _, sec := range fanotifySecurityEvents {
			if e.bit == sec {
				names = append(names, e.name)
			}
		}
	}
	if len(names) == 0 {
		return ""
	}
	return strings.Join(names, ",")
}

// ownerOf asks the package database who owns a path.
//
// The second answer says whether the first is worth anything. A package
// database that was not read (none was found, the one found could not be read,
// or the index was truncated at its cap) and a package manager this resolver
// does not read (rpm) cannot say that no package owns a path. Treating that
// silence as "nobody owns it" reports every library, every fanotify listener,
// every generator unit and every pinned BPF object on the host as unowned —
// which is the whole host flagged, on every distribution whose package
// database this resolver does not read.
func ownerOf(r *provenance.Resolver, path string) (owner string, known bool) {
	if r == nil {
		return "", false
	}
	p := r.Lookup(path, provenance.Digests{})
	switch p.State {
	case provenance.Unowned:
		return "", true // the database was read, and no package lists this path
	case provenance.Unknown, provenance.Unsupported:
		return "", false
	}
	return p.Package, true
}

// listDir lists the names in a directory, sorted.
//
// A directory that is *absent* yields nothing and no error: the surfaces here
// (a systemd generator directory, a bpffs root) are absent on most hosts, and
// an absent surface has nothing to report. A directory that exists and cannot
// be read is a different thing — a permission problem — and it is returned as
// an error so the layer can say so.
func listDir(path string) ([]string, error) {
	entries, err := os.ReadDir(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out, nil
}

// listBPFPins walks /sys/fs/bpf recursively (bounded, never following symlinks)
// and returns every pinned BPF object path, including objects pinned under
// subdirectories such as /sys/fs/bpf/tc/globals/ or /sys/fs/bpf/xdp/.
func listBPFPins(root string) ([]string, error) {
	if _, err := os.ReadDir(root); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	const maxBPFEntries = 1024
	const maxBPFDepth = 5
	var out []string
	baseDepth := strings.Count(filepath.Clean(root), string(filepath.Separator))
	_ = filepath.WalkDir(safefs.WalkRoot(root), func(p string, d fs.DirEntry, err error) error { // audit:ok best-effort bpffs walk; root reachability already verified by ReadDir above
		if err != nil { // audit:ok skip unreadable bpffs subdirectories
			return nil
		}
		if p == root {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		depth := strings.Count(filepath.Clean(p), string(filepath.Separator)) - baseDepth
		if d.IsDir() {
			if depth >= maxBPFDepth {
				return filepath.SkipDir
			}
			return nil
		}
		out = append(out, p)
		if len(out) >= maxBPFEntries {
			return filepath.SkipAll
		}
		return nil
	})
	sort.Strings(out)
	return out, nil
}

// checkKernelTaint inspects /proc/sys/kernel/tainted for security-relevant
// loadable-module taint bits (forced load/unload, out-of-tree, unsigned).
func checkKernelTaint(procRoot string, r *Result) {
	raw, err := safefs.ReadFile(filepath.Join(procRoot, "sys/kernel/tainted"), 64)
	if err != nil {
		return
	}
	val, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil || val == 0 {
		return
	}
	var flags []string
	if val&(1<<1) != 0 {
		flags = append(flags, "F:forced-module")
	}
	if val&(1<<4) != 0 {
		flags = append(flags, "R:forced-rmmod")
	}
	if val&(1<<12) != 0 {
		flags = append(flags, "O:out-of-tree-module")
	}
	if val&(1<<13) != 0 {
		flags = append(flags, "E:unsigned-module")
	}
	if len(flags) == 0 {
		return
	}
	r.Findings = append(r.Findings, Finding{
		Class:     ClassKernelTainted,
		Score:     5,
		Technique: "T1014",
		Detail:    "kernel reports security-relevant module taint flags (" + strings.Join(flags, ", ") + ")",
		Evidence:  filepath.Join(procRoot, "sys/kernel/tainted"),
	})
}

// checkHiddenPIDs cross-checks PIDs recorded in cgroup.procs under
// /sys/fs/cgroup against the numeric entries visible in /proc. A process that
// exists in cgroup accounting and responds to /proc/<pid>/stat yet is missing
// from /proc readdir is the classic getdents/procfs rootkit hiding discrepancy.
func checkHiddenPIDs(procRoot, root string, procs []procInfo, r *Result) {
	if len(procs) == 0 {
		return
	}
	cgRoot := filepath.Join(root, "sys/fs/cgroup")
	if _, err := os.ReadDir(cgRoot); err != nil {
		return
	}
	visible := make(map[int]bool, len(procs))
	for _, p := range procs {
		visible[p.pid] = true
	}
	reported := map[int]bool{}
	const maxCgroupFiles = 2048
	filesWalked := 0
	_ = filepath.WalkDir(safefs.WalkRoot(cgRoot), func(p string, d fs.DirEntry, err error) error { // audit:ok best-effort cgroupfs walk; ephemeral cgroups may vanish mid-scan
		if err != nil { // audit:ok skip ephemeral or permission-restricted cgroup subdirs
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if d.Name() != "cgroup.procs" {
			return nil
		}
		filesWalked++
		if filesWalked > maxCgroupFiles {
			return filepath.SkipAll
		}
		data, rerr := safefs.ReadFile(p, 256<<10)
		if rerr != nil { // audit:ok skip cgroup.procs that vanished or cannot be read
			return nil
		}
		for _, line := range strings.Split(string(data), "\n") {
			pid, perr := strconv.Atoi(strings.TrimSpace(line))
			if perr != nil || pid <= 0 || visible[pid] || reported[pid] {
				continue
			}
			// Re-verify the PID is actually still alive (not a short-lived process
			// that spawned after readProcesses finished) by checking both direct
			// stat access AND re-checking /proc directory membership.
			procDir := filepath.Join(procRoot, strconv.Itoa(pid))
			if _, serr := os.Stat(filepath.Join(procDir, "stat")); serr != nil { // audit:ok process exited before verification
				continue
			}
			// Re-read /proc directory once to rule out a brand-new PID spawned
			// between readProcesses and cgroup walk.
			if isPIDListedInProc(procRoot, pid) {
				visible[pid] = true
				continue
			}
			reported[pid] = true
			exe, _ := os.Readlink(filepath.Join(procDir, "exe")) // audit:ok best-effort evidence enrichment; finding still emitted when exe unreadable
			ev := procDir
			if exe != "" {
				ev = exe + " " + procDir
			}
			r.Findings = append(r.Findings, Finding{
				Class:     ClassHiddenPID,
				Score:     9,
				Technique: "T1014",
				Detail:    fmt.Sprintf("pid %d is active in %s and accessible via /proc/%d/stat yet hidden from /proc directory enumeration", pid, p, pid),
				Evidence:  ev,
				PID:       pid,
			})
		}
		return nil
	})
}

func isPIDListedInProc(procRoot string, pid int) bool {
	want := strconv.Itoa(pid)
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return true // fail-safe: do not claim hidden if /proc became unreadable
	}
	for _, e := range entries {
		if e.Name() == want {
			return true
		}
	}
	return false
}

// checkHiddenKernelModules compares live loadable kernel modules visible under
// /sys/module/<name> (those with a refcnt file and live initstate) against
// /proc/modules. An LKM rootkit that unlinks itself from the kernel's module
// list via list_del(&THIS_MODULE->list) vanishes from /proc/modules while its
// kobject often remains under /sys/module.
func checkHiddenKernelModules(procRoot, root string, r *Result) {
	procModsRaw, err := safefs.ReadFile(filepath.Join(procRoot, "modules"), 2<<20)
	if err != nil || len(procModsRaw) == 0 {
		return
	}
	listed := make(map[string]bool)
	for _, line := range bytes.Split(procModsRaw, []byte{'\n'}) {
		fields := bytes.Fields(line)
		if len(fields) > 0 {
			listed[string(fields[0])] = true
		}
	}
	if len(listed) == 0 {
		return
	}
	sysModDir := filepath.Join(root, "sys/module")
	mods, err := listDir(sysModDir)
	if err != nil || len(mods) == 0 {
		return
	}
	for _, name := range mods {
		if listed[name] {
			continue
		}
		modDir := filepath.Join(sysModDir, name)
		// Built-in kernel modules live in /sys/module too, but only loadable
		// kernel modules (.ko) expose a refcnt file.
		if _, err := os.Lstat(filepath.Join(modDir, "refcnt")); err != nil { // audit:ok built-in kernel modules have no refcnt file; only loadable modules (.ko) do
			continue
		}
		// Skip modules that are currently loading or unloading to avoid races.
		if initRaw, err := safefs.ReadFile(filepath.Join(modDir, "initstate"), 64); err == nil {
			if strings.TrimSpace(string(initRaw)) != "live" {
				continue
			}
		}
		r.Findings = append(r.Findings, Finding{
			Class:     ClassHiddenKernelModule,
			Score:     9,
			Technique: "T1014",
			Detail:    "loadable kernel module " + name + " has a live sysfs entry (/sys/module/" + name + "/refcnt) but is hidden from /proc/modules",
			Evidence:  filepath.Join("/sys/module", name),
		})
	}
}
