package posture

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/s-b-repo/cau/internal/safefs"
)

// KernelGuardStatus describes whether a Linux host meets all prerequisites for
// running the companion cau-kernel BPF-LSM execution and network-shell guards.
type KernelGuardStatus struct {
	BTFPresent       bool     `json:"btf_present"`
	BPFLSMEnabled    bool     `json:"bpf_lsm_enabled"`
	ActiveLSMs       []string `json:"active_lsms,omitempty"`
	BPFFSMounted     bool     `json:"bpffs_mounted"`
	BinaryInstalled  bool     `json:"binary_installed"`
	BinaryPath       string   `json:"binary_path,omitempty"`
	BPFObjectsDir    string   `json:"bpf_objects_dir,omitempty"`
	BPFObjects       []string `json:"bpf_objects,omitempty"`
	GuardPinned      bool     `json:"guard_pinned"`
	EventsLogPresent bool     `json:"events_log_present"`
	Ready            bool     `json:"ready"`
	Remediation      []string `json:"remediation,omitempty"`
}

// KernelGuardRoots lets tests pass synthetic sysfs/fs roots without touching
// the real host kernel. Empty fields default to standard Linux paths.
type KernelGuardRoots struct {
	BTFPath       string
	LSMPath       string
	BPFFSPinDir   string
	BPFFSRoot     string
	EventsLogPath string
	BinaryPaths     []string
	ObjectDirs      []string
	BPFFSMountCheck func(string) bool
}

// CheckKernelGuard inspects Linux kernel BTF, active LSMs, bpffs mount, and
// installed cau-kernel binary + CO-RE BPF objects.
func CheckKernelGuard(roots KernelGuardRoots) KernelGuardStatus {
	if roots.BTFPath == "" {
		roots.BTFPath = "/sys/kernel/btf/vmlinux"
	}
	if roots.LSMPath == "" {
		roots.LSMPath = "/sys/kernel/security/lsm"
	}
	if roots.BPFFSRoot == "" {
		roots.BPFFSRoot = "/sys/fs/bpf"
	}
	if roots.BPFFSPinDir == "" {
		roots.BPFFSPinDir = "/sys/fs/bpf/cau-kernel"
	}
	if roots.EventsLogPath == "" {
		roots.EventsLogPath = "/run/cau/kernel-events.jsonl"
	}
	if len(roots.BinaryPaths) == 0 {
		roots.BinaryPaths = []string{"/usr/bin/cau-kernel", "/usr/local/bin/cau-kernel", "/opt/cau-kernel/cau-kernel"}
	}
	if len(roots.ObjectDirs) == 0 {
		roots.ObjectDirs = []string{"/usr/share/cau-kernel", "/usr/local/share/cau-kernel", "/usr/lib/cau-kernel", "/opt/cau-kernel/bpf"}
	}

	var st KernelGuardStatus
	if fi, err := os.Stat(roots.BTFPath); err == nil && !fi.IsDir() {
		st.BTFPresent = true
	} else {
		st.Remediation = append(st.Remediation, "kernel BTF missing at "+roots.BTFPath+" (requires Linux >= 5.7 with CONFIG_DEBUG_INFO_BTF=y)")
	}

	if raw, err := safefs.ReadFile(roots.LSMPath, 4096); err == nil {
		for _, tok := range strings.Split(strings.TrimSpace(string(raw)), ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			st.ActiveLSMs = append(st.ActiveLSMs, tok)
			if tok == "bpf" {
				st.BPFLSMEnabled = true
			}
		}
	}
	if !st.BPFLSMEnabled {
		if len(st.ActiveLSMs) > 0 {
			suggested := append(append([]string(nil), st.ActiveLSMs...), "bpf")
			st.Remediation = append(st.Remediation, fmt.Sprintf("BPF-LSM inactive in %s; add lsm=%s to GRUB_CMDLINE_LINUX and reboot", roots.LSMPath, strings.Join(suggested, ",")))
		} else {
			st.Remediation = append(st.Remediation, fmt.Sprintf("BPF-LSM inactive or unreadable in %s; read your distro's active LSM list (SELinux or AppArmor), append ,bpf to lsm=... in GRUB_CMDLINE_LINUX, and reboot", roots.LSMPath))
		}
	}

	mountCheck := roots.BPFFSMountCheck
	if mountCheck == nil {
		mountCheck = isBPFFSMount
	}
	if mountCheck(roots.BPFFSRoot) {
		st.BPFFSMounted = true
	} else {
		st.Remediation = append(st.Remediation, "bpffs not mounted at "+roots.BPFFSRoot+" (mount -t bpf bpffs /sys/fs/bpf)")
	}

	for _, p := range roots.BinaryPaths {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() && fi.Mode().Perm()&0o111 != 0 {
			st.BinaryInstalled = true
			st.BinaryPath = p
			break
		}
	}
	if !st.BinaryInstalled {
		st.Remediation = append(st.Remediation, "install pinned cau-kernel binary & BPF objects with scripts/install-cau-kernel.sh")
	}

	for _, dir := range roots.ObjectDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				st.Remediation = append(st.Remediation, fmt.Sprintf("could not inspect %s: %v", dir, err))
			}
			continue // audit:ok absent candidate directory is skipped while errors above are recorded
		}
		var objs []string
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".bpf.o") {
				objs = append(objs, e.Name())
			}
		}
		if len(objs) > 0 {
			st.BPFObjectsDir = dir
			st.BPFObjects = objs
			break
		}
	}
	if len(st.BPFObjects) == 0 {
		st.Remediation = append(st.Remediation, "install CO-RE eBPF-LSM objects (*.bpf.o) into /usr/share/cau-kernel")
	}

	if fi, err := os.Stat(roots.BPFFSPinDir); err == nil && fi.IsDir() {
		if entries, rerr := os.ReadDir(roots.BPFFSPinDir); rerr == nil && len(entries) > 0 {
			st.GuardPinned = true
		}
	}
	if fi, err := os.Stat(filepath.Clean(roots.EventsLogPath)); err == nil && !fi.IsDir() {
		st.EventsLogPresent = true
	}

	st.Ready = st.BTFPresent && st.BPFLSMEnabled && st.BPFFSMounted && st.BinaryInstalled && len(st.BPFObjects) > 0
	return st
}
