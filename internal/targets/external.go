package targets

import (
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/s-b-repo/cau/internal/safefs"
)

// ExternalMount describes one discovered mounted external or removable volume.
type ExternalMount struct {
	Path      string `json:"path"`
	Device    string `json:"device,omitempty"`
	FSType    string `json:"fs_type,omitempty"`
	Removable bool   `json:"removable"`
	Transport string `json:"transport,omitempty"`
	ReadOnly  bool   `json:"read_only,omitempty"`
}

// ExternalFinding is a removable-media-specific finding raised by rapid mount
// triage (autorun.inf abuse, root .desktop lures, .lnk + hidden payload combos).
type ExternalFinding struct {
	Class      string `json:"class"`
	Score      int    `json:"score"`
	Technique  string `json:"technique"`
	Path       string `json:"path"`
	Detail     string `json:"detail"`
	Evidence   string `json:"evidence,omitempty"`
	Executable string `json:"executable,omitempty"`
}

const (
	techRemovableMedia = "T1091"     // Replication Through Removable Media
	techHideArtifacts  = "T1564.001" // Hide Artifacts: Hidden Files and Directories

	maxExternalTriageEntries = 512
	maxExternalTriageBytes   = 256 << 10
)

// pseudoFSTypes are kernel/virtual filesystems that are never external storage.
var pseudoFSTypes = map[string]bool{
	"proc": true, "sysfs": true, "tmpfs": true, "devtmpfs": true, "devpts": true,
	"cgroup": true, "cgroup2": true, "pstore": true, "securityfs": true,
	"debugfs": true, "tracefs": true, "configfs": true, "fusectl": true,
	"hugetlbfs": true, "mqueue": true, "autofs": true, "overlay": true,
	"squashfs": true, "ramfs": true, "rpc_pipefs": true, "nfsd": true,
	"binfmt_misc": true, "efivarfs": true, "bpf": true, "nsfs": true,
	"selinuxfs": true, "fuse.portal": true, "fuse.lxcfs": true, "fuse.snapfuse": true,
}

// systemMountPoints are OS mount points that must never be classified as
// external storage even when running off a live USB image.
var systemMountPoints = map[string]bool{
	"/": true, "/boot": true, "/boot/efi": true, "/home": true, "/var": true,
	"/usr": true, "/etc": true, "/tmp": true, "/proc": true, "/sys": true,
	"/dev": true, "/run": true, "/opt": true, "/srv": true, "/root": true,
	"/lib": true, "/lib64": true, "/bin": true, "/sbin": true,
}

// DiscoverExternalStorage returns currently mounted removable/external storage
// volumes on the host (or fixture tree when Options.MountsPath/HostRoot are set).
func DiscoverExternalStorage(opts Options) []ExternalMount {
	if opts.MountsPath != "" || !opts.isLiveHost() {
		return discoverLinuxExternalMounts(opts)
	}
	return discoverPlatformExternalStorage(opts)
}

// discoverLinuxExternalMounts parses /proc/self/mountinfo (or /proc/mounts) and
// checks mount-point prefixes (/media, /run/media, /mnt) plus /sys/block
// removable/USB/MMC/optical metadata.
func discoverLinuxExternalMounts(opts Options) []ExternalMount {
	mountsPath := opts.MountsPath
	if mountsPath == "" {
		if opts.isLiveHost() {
			mountsPath = "/proc/self/mountinfo"
			if _, err := os.Stat(mountsPath); err != nil {
				mountsPath = "/proc/mounts"
			}
		} else {
			mountsPath = opts.joinHost("proc/self/mountinfo")
			if _, err := os.Stat(mountsPath); err != nil {
				mountsPath = opts.joinHost("proc/mounts")
			}
		}
	}
	sysBlock := opts.SysBlockRoot
	if sysBlock == "" {
		sysBlock = opts.joinHost("sys/block")
	}

	f, err := os.Open(mountsPath)
	if err != nil { // audit:ok optional mount table may be absent on non-Linux or fixture roots
		return nil
	}
	rawMounts, readErr := io.ReadAll(io.LimitReader(f, 4<<20))
	_ = f.Close()
	if readErr != nil { // audit:ok best-effort mount table read
		return nil
	}

	seen := make(map[string]bool)
	var out []ExternalMount
	for _, rawLine := range strings.Split(string(rawMounts), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		mp, fstype, source, mountOpts, ok := parseMountLine(line)
		if !ok || mp == "" {
			continue
		}
		mp = filepath.Clean(mp)
		if pseudoFSTypes[fstype] || systemMountPoints[mp] {
			continue
		}
		if strings.HasPrefix(mp, "/snap/") || strings.HasPrefix(mp, "/var/lib/snapd/") ||
			strings.HasPrefix(mp, "/var/lib/docker/") || strings.HasPrefix(mp, "/var/lib/containers/") ||
			strings.HasPrefix(mp, "/run/user/") && !strings.Contains(mp, "/gvfs/") && !strings.Contains(mp, "/media/") {
			continue
		}

		// When testing with a non-"/" HostRoot, match fixture mount points too.
		effectiveMP := mp
		if !opts.isLiveHost() && !strings.HasPrefix(mp, opts.hostRoot()+string(filepath.Separator)) && mp != opts.hostRoot() {
			effectiveMP = opts.joinHost(mp)
		}

		inMediaTree := isExternalMountPrefix(mp, opts.hostRoot())
		removable, transport := probeBlockRemovable(source, sysBlock)
		if !inMediaTree && !removable {
			continue
		}
		// Skip loopback devices unless explicitly mounted under a media/mnt tree
		// (e.g. a manually mounted ISO or USB disk image).
		if strings.HasPrefix(source, "/dev/loop") && !inMediaTree {
			continue
		}
		if transport == "" && inMediaTree {
			transport = "mount-path"
		}
		if fi, err := os.Stat(effectiveMP); err != nil || !fi.IsDir() {
			continue
		}
		if seen[effectiveMP] {
			continue
		}
		seen[effectiveMP] = true
		out = append(out, ExternalMount{
			Path:      effectiveMP,
			Device:    source,
			FSType:    fstype,
			Removable: removable || inMediaTree,
			Transport: transport,
			ReadOnly:  hasMountOption(mountOpts, "ro"),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// parseMountLine supports both /proc/self/mountinfo and /proc/mounts formats.
func parseMountLine(line string) (mountPoint, fsType, source, opts string, ok bool) {
	fields := strings.Fields(line)
	if len(fields) < 4 {
		return "", "", "", "", false
	}
	// /proc/self/mountinfo has a " - " separator between optional fields and
	// "fstype source superopts".
	sep := -1
	for i := 6; i < len(fields); i++ {
		if fields[i] == "-" {
			sep = i
			break
		}
	}
	if sep >= 6 && sep+3 < len(fields) {
		mountPoint = unescapeMountField(fields[4])
		opts = fields[5]
		fsType = fields[sep+1]
		source = unescapeMountField(fields[sep+2])
		if opts == "" {
			opts = fields[sep+3]
		}
		return mountPoint, fsType, source, opts, true
	}
	// Fallback: /proc/mounts format: source mountpoint fstype opts dump pass
	if len(fields) >= 4 {
		source = unescapeMountField(fields[0])
		mountPoint = unescapeMountField(fields[1])
		fsType = fields[2]
		opts = fields[3]
		return mountPoint, fsType, source, opts, true
	}
	return "", "", "", "", false
}

// unescapeMountField decodes kernel octal escapes (\040, \011, \012, \134)
// found in /proc/self/mountinfo and /proc/mounts.
func unescapeMountField(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func hasMountOption(opts, target string) bool {
	for _, o := range strings.Split(opts, ",") {
		if o == target {
			return true
		}
	}
	return false
}

func isExternalMountPrefix(mp, hostRoot string) bool {
	check := mp
	if hostRoot != "" && hostRoot != "/" {
		if rel, err := filepath.Rel(hostRoot, mp); err == nil && !strings.HasPrefix(rel, "..") {
			check = "/" + filepath.ToSlash(rel)
		}
	}
	if check == "/mnt" {
		return true
	}
	for _, pre := range []string{"/media/", "/run/media/", "/var/run/media/", "/mnt/", "/Volumes/"} {
		if strings.HasPrefix(check, pre) && len(check) > len(pre) {
			return true
		}
	}
	if strings.Contains(check, "/gvfs/") {
		return true
	}
	return false
}

// baseBlockDevice reduces a Linux partition device path like /dev/sdb1,
// /dev/mmcblk0p1, or /dev/nvme1n1p2 to its parent /sys/block entry name.
func baseBlockDevice(source string) string {
	if !strings.HasPrefix(source, "/dev/") {
		return ""
	}
	base := filepath.Base(source)
	if base == "" || strings.HasPrefix(base, "loop") {
		return ""
	}
	// Optical drives (sr0, sr1) have no partition suffix.
	if strings.HasPrefix(base, "sr") || strings.HasPrefix(base, "cdrom") {
		return base
	}
	// mmcblk0p1, nvme0n1p1, nbd0p1 -> strip trailing p<digits>.
	if idx := strings.LastIndexByte(base, 'p'); idx > 0 && idx+1 < len(base) {
		if allDigits(base[idx+1:]) && (strings.HasPrefix(base, "mmcblk") || strings.HasPrefix(base, "nvme") || strings.HasPrefix(base, "nbd")) {
			return base[:idx]
		}
	}
	// sdX1, hdX1, vdX1, xvdX1 -> strip trailing digits.
	end := len(base)
	for end > 0 && base[end-1] >= '0' && base[end-1] <= '9' {
		end--
	}
	if end > 0 && end < len(base) && (strings.HasPrefix(base, "sd") || strings.HasPrefix(base, "hd") || strings.HasPrefix(base, "vd") || strings.HasPrefix(base, "xvd")) {
		return base[:end]
	}
	return base
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// probeBlockRemovable inspects /sys/block/<dev> to determine whether source is
// backed by removable media or an external bus (USB, MMC, FireWire, Thunderbolt, optical).
func probeBlockRemovable(source, sysBlock string) (removable bool, transport string) {
	dev := baseBlockDevice(source)
	if dev == "" {
		return false, ""
	}
	if strings.HasPrefix(dev, "sr") {
		return true, "optical"
	}
	devDir := filepath.Join(sysBlock, dev)
	if target, err := os.Readlink(devDir); err == nil {
		lower := strings.ToLower(target)
		switch {
		case strings.Contains(lower, "/usb"):
			return true, "usb"
		case strings.Contains(lower, "/mmc"):
			return true, "mmc"
		case strings.Contains(lower, "/firewire") || strings.Contains(lower, "/ieee1394"):
			return true, "firewire"
		case strings.Contains(lower, "/thunderbolt"):
			return true, "thunderbolt"
		}
	}
	if raw, err := safefs.ReadFile(filepath.Join(devDir, "removable"), 64); err == nil {
		if strings.TrimSpace(string(raw)) == "1" {
			return true, "removable"
		}
	}
	return false, ""
}

// ── Removable-media triage (T1091) ───────────────────────────────────────────

var (
	autorunHostileRe = regexp.MustCompile(`(?i)\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?|cmd(?:\.exe)?|wscript(?:\.exe)?|cscript(?:\.exe)?|mshta(?:\.exe)?|rundll32(?:\.exe)?|regsvr32(?:\.exe)?|certutil(?:\.exe)?|bitsadmin(?:\.exe)?|curl|wget|bash|sh)\b`)
	autorunScriptExt = map[string]bool{
		".vbs": true, ".vbe": true, ".js": true, ".jse": true, ".ps1": true,
		".bat": true, ".cmd": true, ".hta": true, ".scr": true, ".pif": true,
		".lnk": true, ".wsf": true, ".sh": true, ".com": true, ".msi": true,
	}
	removablePayloadExt = map[string]bool{
		".exe": true, ".dll": true, ".scr": true, ".com": true, ".pif": true,
		".msi": true, ".bat": true, ".cmd": true, ".ps1": true, ".vbs": true,
		".vbe": true, ".js": true, ".jse": true, ".hta": true, ".wsf": true,
		".sh": true, ".elf": true, ".appimage": true,
	}
)

// AuditExternalMount performs a fast, bounded root-level triage of a mounted
// external storage volume for removable-media delivery patterns (ATT&CK T1091):
//   - autorun.inf directives (open=, shellexecute=, shell\...\command=)
//   - Linux autorun / autorun.sh / .autorun scripts
//   - root .desktop lure files launching hidden/relative payloads or shells
//   - root .lnk shortcut lures paired with hidden executables/scripts
func AuditExternalMount(mountPath string, skip func(string) bool) []ExternalFinding {
	if skip != nil && skip(mountPath) {
		return nil
	}
	entries, err := os.ReadDir(mountPath)
	if err != nil { // audit:ok unreadable or unmounted volume yields no triage findings
		return nil
	}
	if len(entries) > maxExternalTriageEntries {
		entries = entries[:maxExternalTriageEntries]
	}

	var out []ExternalFinding
	var lnkPath, hiddenPayload, autorunPath string

	for _, e := range entries {
		name := e.Name()
		lower := strings.ToLower(name)
		full := filepath.Join(mountPath, name)

		if e.Type()&os.ModeSymlink != 0 || skip != nil && skip(full) {
			continue
		}

		// 1) autorun.inf in drive root.
		if !e.IsDir() && lower == "autorun.inf" {
			autorunPath = full
			out = append(out, auditAutorunINF(mountPath, full)...)
			continue
		}

		// 2) Linux root autorun shell script.
		if !e.IsDir() && (lower == "autorun" || lower == "autorun.sh" || lower == ".autorun") {
			out = append(out, ExternalFinding{
				Class: "external.removable.autorun-script", Score: 8, Technique: techRemovableMedia,
				Path: full, Executable: full,
				Detail:   "removable storage carries a root autorun script",
				Evidence: name,
			})
			continue
		}

		// 3) Root .desktop lure file.
		if !e.IsDir() && strings.HasSuffix(lower, ".desktop") {
			if f, ok := auditExternalDesktopLure(mountPath, full); ok {
				out = append(out, f)
			}
			continue
		}

		// 4) Track .lnk shortcuts and hidden payloads on the drive root.
		if !e.IsDir() && strings.HasSuffix(lower, ".lnk") && lnkPath == "" {
			lnkPath = full
		}
		if strings.HasPrefix(name, ".") && name != "." && name != ".." && !isBenignVolumeDotEntry(name) {
			if !e.IsDir() && removablePayloadExt[strings.ToLower(filepath.Ext(name))] && hiddenPayload == "" {
				hiddenPayload = full
			} else if e.IsDir() && hiddenPayload == "" {
				hiddenPayload = findHiddenPayloadInDir(full, skip)
			}
		}
	}

	// Classic USB smuggling: .lnk lure on root paired with a hidden executable/script.
	if lnkPath != "" && hiddenPayload != "" {
		out = append(out, ExternalFinding{
			Class: "external.removable.lnk-hidden-payload", Score: 8, Technique: techRemovableMedia + "," + techHideArtifacts,
			Path: lnkPath, Executable: hiddenPayload,
			Detail:   "removable storage combines a root Windows shortcut (.lnk) with a hidden executable or script",
			Evidence: filepath.Base(lnkPath) + " + " + filepath.Base(hiddenPayload),
		})
	} else if autorunPath != "" && hiddenPayload != "" {
		out = append(out, ExternalFinding{
			Class: "external.removable.autorun-hidden-payload", Score: 8, Technique: techRemovableMedia + "," + techHideArtifacts,
			Path: autorunPath, Executable: hiddenPayload,
			Detail:   "removable storage pairs autorun.inf with a hidden executable or script",
			Evidence: filepath.Base(autorunPath) + " + " + filepath.Base(hiddenPayload),
		})
	}

	return out
}

func isBenignVolumeDotEntry(name string) bool {
	switch strings.ToLower(name) {
	case ".trash", ".trash-1000", ".trashes", ".spotlight-v100", ".fseventsd",
		".temporaryitems", ".documentrevisions-v100", ".volumeicon.icns", ".ds_store":
		return true
	}
	return strings.HasPrefix(name, ".Trash-")
}

func findHiddenPayloadInDir(dir string, skip func(string) bool) string {
	entries, err := os.ReadDir(dir)
	if err != nil { // audit:ok best-effort inspection of hidden subdir on removable volume
		return ""
	}
	limit := min(len(entries), 64)
	for i := 0; i < limit; i++ {
		e := entries[i]
		if e.IsDir() || e.Type()&os.ModeSymlink != 0 {
			continue
		}
		if removablePayloadExt[strings.ToLower(filepath.Ext(e.Name()))] {
			p := filepath.Join(dir, e.Name())
			if skip == nil || !skip(p) {
				return p
			}
		}
	}
	return ""
}

func auditAutorunINF(mountPath, path string) []ExternalFinding {
	f, fi, err := safefs.OpenNoFollow(path)
	if err != nil { // audit:ok autorun.inf may vanish or be a symlink on removable media
		return nil
	}
	defer f.Close()
	if fi.Size() > maxExternalTriageBytes {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxExternalTriageBytes))
	if err != nil || len(raw) == 0 {
		return nil
	}

	var out []ExternalFinding
	inAutorun := false
	for _, rawLine := range strings.Split(string(raw), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			sec := strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			inAutorun = sec == "autorun" || strings.HasPrefix(sec, "autorun.")
			continue
		}
		if !inAutorun {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:eq]))
		val := strings.TrimSpace(line[eq+1:])
		if val == "" {
			continue
		}
		isExecKey := key == "open" || key == "shellexecute" ||
			(strings.HasPrefix(key, "shell\\") && strings.HasSuffix(key, "\\command"))
		if !isExecKey {
			continue
		}

		resolved := resolveMountRelativeTarget(mountPath, val)
		hostile := isHostileAutorunValue(val)
		score := 6
		class := "external.autorun.present"
		detail := "removable storage autorun.inf defines an auto-execution directive"
		if hostile {
			score = 9
			class = "external.autorun.hostile"
			detail = "removable storage autorun.inf launches a LOLBin, script, or hidden payload"
		}
		out = append(out, ExternalFinding{
			Class: class, Score: score, Technique: techRemovableMedia,
			Path: path, Executable: resolved,
			Detail: detail, Evidence: key + "=" + val,
		})
	}
	return out
}

func isHostileAutorunValue(val string) bool {
	if autorunHostileRe.MatchString(val) {
		return true
	}
	norm := strings.ReplaceAll(strings.Trim(val, `"'`), `\`, `/`)
	first := norm
	if fields := strings.Fields(norm); len(fields) > 0 {
		first = strings.Trim(fields[0], `"'`)
	}
	if autorunScriptExt[strings.ToLower(filepath.Ext(first))] {
		return true
	}
	// Hidden target component such as .hidden/run.exe or .payload.exe.
	for _, seg := range strings.Split(first, "/") {
		if strings.HasPrefix(seg, ".") && seg != "." && seg != ".." {
			return true
		}
	}
	return false
}

func resolveMountRelativeTarget(mountPath, rawVal string) string {
	tok := strings.TrimSpace(rawVal)
	if tok == "" {
		return ""
	}
	if strings.HasPrefix(tok, `"`) {
		if end := strings.IndexByte(tok[1:], '"'); end >= 0 {
			tok = tok[1 : 1+end]
		}
	} else if fields := strings.Fields(tok); len(fields) > 0 {
		tok = fields[0]
	}
	tok = strings.ReplaceAll(tok, `\`, `/`)
	tok = strings.TrimPrefix(tok, "./")
	tok = strings.TrimPrefix(tok, "/")
	if tok == "" || strings.Contains(tok, ":") {
		return ""
	}
	cand := filepath.Clean(filepath.Join(mountPath, tok))
	cleanMount := filepath.Clean(mountPath)
	if !strings.HasPrefix(cand, cleanMount+string(filepath.Separator)) {
		return ""
	}
	if fi, err := os.Lstat(cand); err == nil && fi.Mode().IsRegular() {
		return cand
	}
	return ""
}

func auditExternalDesktopLure(mountPath, path string) (ExternalFinding, bool) {
	f, fi, err := safefs.OpenNoFollow(path)
	if err != nil { // audit:ok best-effort inspection of .desktop lure on removable media
		return ExternalFinding{}, false
	}
	defer f.Close()
	if fi.Size() > maxExternalTriageBytes {
		return ExternalFinding{}, false
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxExternalTriageBytes))
	if err != nil || len(raw) == 0 {
		return ExternalFinding{}, false
	}
	hasEntry := false
	execVal := ""
	for _, rawLine := range strings.Split(string(raw), "\n") {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			hasEntry = line == "[Desktop Entry]"
			continue
		}
		if hasEntry && strings.HasPrefix(line, "Exec=") {
			execVal = strings.TrimSpace(strings.TrimPrefix(line, "Exec="))
			break
		}
	}
	if !hasEntry || execVal == "" {
		return ExternalFinding{}, false
	}
	resolved := resolveMountRelativeTarget(mountPath, execVal)
	return ExternalFinding{
		Class: "external.removable.desktop-lure", Score: 8, Technique: techRemovableMedia,
		Path: path, Executable: resolved,
		Detail:   "removable storage carries a root .desktop launcher that executes commands on click",
		Evidence: "Exec=" + execVal,
	}, true
}
