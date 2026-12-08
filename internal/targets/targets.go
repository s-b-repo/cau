// Package targets discovers external/removable storage mounts, Wine/Proton
// prefixes, and installed VM environments (VirtualBox, libvirt/QEMU/KVM,
// VMware) in pure Go without spawning external processes.
//
// All discovery functions are read-only, bounded in directory entries and file
// bytes, and accept injectable roots in Options so they are unit-testable
// against fixture trees without touching the host.
package targets

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

const (
	// VMDiskSkipThreshold is the file size above which known virtual-machine
	// disk/memory blobs (.vdi, .vmdk, .qcow2, .vhd, .vhdx, .vmem, ...) are
	// skipped during bulk directory walks and real-time defend sweeps so live
	// VM I/O never burns CPU or floods alerts with file.too-large. Small files
	// carrying those extensions (such as text VMDK descriptors or disguised
	// payloads under 16 MiB) are still scanned.
	VMDiskSkipThreshold int64 = 16 << 20

	// ExternalAutoSweepMaxFileSize bounds individual file scans during automatic
	// background sweeps of newly mounted external storage in `cau defend`, so
	// plugging in a drive with multi-GB video or ISO backups does not stall
	// real-time scanning. On-demand `cau scan --external` scans all sizes up to
	// the scanner's own streaming rules.
	ExternalAutoSweepMaxFileSize int64 = 64 << 20

	// RawDiskSkipThreshold bounds raw .img/.raw disk blobs inside VM directories.
	RawDiskSkipThreshold int64 = 64 << 20
)

// Options configure host target discovery. The zero value inspects the live host.
type Options struct {
	// HostRoot overrides "/" when locating /etc/passwd, /etc/libvirt, /media, etc.
	HostRoot string
	// MountsPath overrides "/proc/self/mountinfo" (Linux mount table).
	MountsPath string
	// SysBlockRoot overrides "/sys/block" (Linux removable/USB device checks).
	SysBlockRoot string
	// HomeDirs overrides the user home directories discovered from /etc/passwd.
	// Paths are relative to HostRoot when HostRoot != "/" unless already inside HostRoot.
	HomeDirs []string
	// IncludeEnvWinePrefix includes $WINEPREFIX when HostRoot is "/".
	IncludeEnvWinePrefix bool
}

func (o Options) hostRoot() string {
	if o.HostRoot == "" {
		return "/"
	}
	return filepath.Clean(o.HostRoot)
}

func (o Options) isLiveHost() bool {
	r := o.hostRoot()
	return r == "/" || r == string(filepath.Separator)
}

func (o Options) joinHost(rel string) string {
	rel = strings.TrimPrefix(rel, "/")
	if o.isLiveHost() {
		return filepath.Join("/", rel)
	}
	return filepath.Join(o.hostRoot(), rel)
}

func (o Options) relToHost(abs string) string {
	if o.isLiveHost() {
		return strings.TrimPrefix(filepath.Clean(abs), "/")
	}
	rel, err := filepath.Rel(o.hostRoot(), abs)
	if err != nil || strings.HasPrefix(rel, "..") {
		return strings.TrimPrefix(filepath.Clean(abs), "/")
	}
	return filepath.ToSlash(rel)
}

type userHome struct {
	name string
	// abs is the filesystem path usable with os.Stat/os.ReadDir (includes HostRoot).
	abs string
	// rel is the path relative to HostRoot without leading slash (e.g. "home/kali").
	rel string
}

// discoverUserHomes returns real local user home directories (UID 0 or >= 1000,
// excluding nobody/65534), deduplicated and sorted.
func discoverUserHomes(opts Options) []userHome {
	seen := make(map[string]bool)
	var out []userHome
	add := func(name, abs, rel string) {
		abs = filepath.Clean(abs)
		if abs == "" || abs == "/" || seen[abs] {
			return
		}
		if fi, err := os.Stat(abs); err != nil || !fi.IsDir() {
			return
		}
		seen[abs] = true
		out = append(out, userHome{name: name, abs: abs, rel: strings.TrimPrefix(filepath.ToSlash(rel), "/")})
	}

	if len(opts.HomeDirs) > 0 {
		for _, h := range opts.HomeDirs {
			if h == "" {
				continue
			}
			abs := h
			if !opts.isLiveHost() && !strings.HasPrefix(filepath.Clean(h), opts.hostRoot()+string(filepath.Separator)) && filepath.Clean(h) != opts.hostRoot() {
				abs = opts.joinHost(h)
			}
			add(filepath.Base(abs), abs, opts.relToHost(abs))
		}
		sort.Slice(out, func(i, j int) bool { return out[i].abs < out[j].abs })
		return out
	}

	passwdPath := opts.joinHost("etc/passwd")
	f, openErr := os.Open(passwdPath)
	if openErr == nil {
		raw, readErr := io.ReadAll(io.LimitReader(f, 4<<20))
		_ = f.Close()
		if readErr == nil {
			for _, line := range strings.Split(string(raw), "\n") {
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				fields := strings.Split(line, ":")
				if len(fields) < 7 {
					continue
				}
				uid, err := strconv.Atoi(fields[2])
				if err != nil { // audit:ok skip malformed passwd line and keep reading remaining accounts
					continue
				}
				if (uid == 0 || uid >= 1000) && uid != 65534 && strings.HasPrefix(fields[5], "/") && fields[5] != "/" {
					rel := strings.TrimPrefix(fields[5], "/")
					add(fields[0], opts.joinHost(rel), rel)
				}
			}
		}
	}

	// Fallback on non-Linux or minimal environments where /etc/passwd is absent.
	if len(out) == 0 && opts.isLiveHost() {
		if h, err := os.UserHomeDir(); err == nil && h != "" && h != "/" {
			add(filepath.Base(h), h, strings.TrimPrefix(filepath.Clean(h), "/"))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].abs < out[j].abs })
	return out
}

// vmDiskBlobExts are virtual-machine disk and memory snapshot image extensions
// that routinely reach tens of gigabytes and churn continuously while a guest runs.
var vmDiskBlobExts = map[string]bool{
	".vdi":   true,
	".vmdk":  true,
	".qcow2": true,
	".qcow":  true,
	".vhd":   true,
	".vhdx":  true,
	".hdd":   true,
	".qed":   true,
	".vmem":  true,
	".vmsn":  true,
	".vmss":  true,
	".sav":   true,
	".nvram": true,
}

var rawDiskBlobExts = map[string]bool{
	".raw": true,
	".img": true,
	".ova": true,
}

// IsVMDiskImageExt reports whether path carries a virtual disk or VM memory
// snapshot file extension.
func IsVMDiskImageExt(path string) bool {
	return vmDiskBlobExts[strings.ToLower(filepath.Ext(path))]
}

// IsLargeVMDiskBlob reports whether a file at path of size bytes should be
// skipped during VM directory scans and real-time defend monitoring to avoid
// reading multi-GB guest disk images into CPU/RAM. Small files (< 16 MiB, e.g.
// VMDK text descriptors or disguised payloads) are never skipped.
func IsLargeVMDiskBlob(path string, size int64) bool {
	ext := strings.ToLower(filepath.Ext(path))
	if vmDiskBlobExts[ext] && size > VMDiskSkipThreshold {
		return true
	}
	if rawDiskBlobExts[ext] && size > RawDiskSkipThreshold {
		return true
	}
	return false
}

// ShouldSkipInDefend reports whether a file should be skipped by real-time
// defend watching/sweeping because it is a large VM disk/memory image blob.
func ShouldSkipInDefend(path string, size int64) bool {
	return IsVMDiskImageExt(path) && size > VMDiskSkipThreshold
}

// IsHighRiskFile reports whether a filename carries an executable, script,
// shortcut, archive, document, or hidden-artifact shape prioritized during
// bounded external-storage sweeps.
func IsHighRiskFile(path string) bool {
	base := filepath.Base(path)
	if strings.HasPrefix(base, ".") && base != "." && base != ".." {
		return true
	}
	if strings.EqualFold(base, "autorun.inf") || strings.EqualFold(base, "autorun") || strings.EqualFold(base, "autorun.sh") {
		return true
	}
	switch strings.ToLower(filepath.Ext(base)) {
	case ".exe", ".dll", ".scr", ".com", ".pif", ".msi", ".msp", ".cpl", ".ocx", ".sys",
		".lnk", ".url", ".desktop", ".appimage", ".deb", ".rpm", ".pkg", ".apk", ".elf", ".so", ".dylib",
		".sh", ".bash", ".zsh", ".py", ".pl", ".rb", ".php", ".jsp", ".asp", ".aspx",
		".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".chm",
		".doc", ".docm", ".xls", ".xlsm", ".ppt", ".pptm", ".rtf", ".pdf", ".one",
		".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".iso", ".cab",
		".reg", ".inf", ".vbox", ".vmx", ".xml", ".ovf":
		return true
	}
	return false
}

// currentGOOS is a variable so tests can exercise OS-neutral code paths when needed.
var currentGOOS = runtime.GOOS
