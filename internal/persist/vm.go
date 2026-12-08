package persist

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/s-b-repo/cau/internal/targets"
)

const (
	techVirtualInst = "T1564.006" // Hide Artifacts: Run Virtual Instance
	techFirmware    = "T1542.001" // Pre-OS Boot: System Firmware
)

var (
	libvirtEmulatorRe    = regexp.MustCompile(`(?i)<emulator>\s*([^<\s]+)\s*</emulator>`)
	libvirtNetScriptRe   = regexp.MustCompile(`(?i)<(?:script|downscript)\b[^>]*\bpath=["']([^"']+)["']`)
	libvirtQemuCmdRe     = regexp.MustCompile(`(?i)<qemu:commandline\b`)
	libvirtQemuHostileRe = regexp.MustCompile(`(?i)(?:LD_PRELOAD|script=/(?:tmp|var/tmp|dev/shm)/|chardev\b[^\n]{0,80}\b(?:pipe|exec):|/etc/shadow)`)
)

// checkVMs audits installed virtualization environments (libvirt/QEMU/KVM,
// VirtualBox, and VMware) for hypervisor-level persistence and host exposure:
//   - /etc/libvirt/hooks/* scripts executed as root on VM lifecycle events
//   - libvirt domain XML <qemu:commandline> injections, untrusted <emulator>
//     binaries, dropzone interface scripts, and sensitive host filesystem shares
//   - VirtualBox .vbox and VMware .vmx sensitive host shares and firmware overrides
func (a *audit) checkVMs(accounts []account) {
	a.checkLibvirtHooks()

	homes := make([]string, 0, len(accounts))
	for _, u := range accounts {
		homes = append(homes, u.home)
	}
	vms := targets.DiscoverVMs(targets.Options{
		HostRoot: a.root,
		HomeDirs: homes,
	})
	seenCfg := make(map[string]bool)
	for _, vm := range vms {
		if vm.ConfigPath == "" {
			continue
		}
		rel := a.relPath(vm.ConfigPath)
		if rel == "" || seenCfg[rel] {
			continue
		}
		seenCfg[rel] = true
		switch vm.Hypervisor {
		case "libvirt":
			a.auditLibvirtXML(rel, vm)
		case "virtualbox":
			a.auditVirtualBoxConfig(rel, vm)
		case "vmware":
			a.auditVMwareConfig(rel, vm)
		}
	}
}

func (a *audit) relPath(abs string) string {
	cleanAbs := filepath.Clean(abs)
	if a.root == "/" || a.root == "" {
		return strings.TrimPrefix(cleanAbs, "/")
	}
	cleanRoot := filepath.Clean(a.root)
	if strings.HasPrefix(cleanAbs, cleanRoot+string(filepath.Separator)) {
		return strings.TrimPrefix(filepath.ToSlash(strings.TrimPrefix(cleanAbs, cleanRoot)), "/")
	}
	return strings.TrimPrefix(filepath.ToSlash(cleanAbs), "/")
}

// checkLibvirtHooks audits /etc/libvirt/hooks/* and one level of *.d hook dirs.
// Every hook script here runs as root whenever a libvirt VM starts or stops.
func (a *audit) checkLibvirtHooks() {
	base := "etc/libvirt/hooks"
	for _, rel := range a.list(base) {
		lines := a.read(rel)
		if len(lines) == 0 {
			continue
		}
		a.scanExec(rel, lines, "persist.vm.libvirt-hook", techUdev, nil)
	}
	entries, err := os.ReadDir(filepath.Join(a.root, base))
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() || e.Type()&os.ModeSymlink != 0 {
			continue
		}
		sub := filepath.Join(base, e.Name())
		for _, rel := range a.list(sub) {
			lines := a.read(rel)
			if len(lines) == 0 {
				continue
			}
			a.scanExec(rel, lines, "persist.vm.libvirt-hook", techUdev, nil)
		}
	}
}

func (a *audit) auditLibvirtXML(rel string, vm targets.VMInstall) {
	lines := a.read(rel)
	if len(lines) == 0 {
		return
	}
	inQemuCmd := false
	for i, line := range lines {
		lineNum := i + 1
		if libvirtQemuCmdRe.MatchString(line) {
			inQemuCmd = true
		}
		if inQemuCmd && libvirtQemuHostileRe.MatchString(line) {
			a.add(Finding{
				Class: "persist.vm.libvirt-qemu-args", Score: 8, Technique: techUdev,
				Path: rel, Line: lineNum,
				Detail:   "libvirt domain XML injects a hostile QEMU command-line hook, LD_PRELOAD, or host file read",
				Evidence: line,
			})
		}
		if strings.Contains(strings.ToLower(line), "</qemu:commandline>") {
			inQemuCmd = false
		}

		if m := libvirtEmulatorRe.FindStringSubmatch(line); len(m) == 2 {
			emu := strings.TrimSpace(m[1])
			if emu != "" && isSuspiciousVMPath(emu) {
				a.add(Finding{
					Class: "persist.vm.untrusted-emulator", Score: 8, Technique: techVirtualInst,
					Path: rel, Line: lineNum, Executable: emu,
					Detail:   "libvirt VM domain points <emulator> at a world-writable or non-system binary",
					Evidence: emu,
				})
			}
		}

		if m := libvirtNetScriptRe.FindStringSubmatch(line); len(m) == 2 {
			script := strings.TrimSpace(m[1])
			if script != "" && isSuspiciousVMPath(script) {
				a.add(Finding{
					Class: "persist.vm.libvirt-net-script", Score: 8, Technique: techUdev,
					Path: rel, Line: lineNum, Executable: script,
					Detail:   "libvirt VM network interface runs a hook script from a world-writable or hidden path",
					Evidence: script,
				})
			}
		}
	}

	a.checkSensitiveVMShares(rel, vm)
}

func (a *audit) auditVirtualBoxConfig(rel string, vm targets.VMInstall) {
	// Read via a.read so world-writable checks and checked-file accounting apply.
	if len(a.read(rel)) == 0 {
		return
	}
	a.checkSensitiveVMShares(rel, vm)
}

func (a *audit) auditVMwareConfig(rel string, vm targets.VMInstall) {
	lines := a.read(rel)
	if len(lines) == 0 {
		return
	}
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:eq]))
		val := strings.Trim(strings.TrimSpace(line[eq+1:]), `"`)
		if val == "" {
			continue
		}
		if (key == "bios440.filename" || key == "efi.filename" || key == "efi64.filename") && isSuspiciousVMPath(val) {
			a.add(Finding{
				Class: "persist.vm.firmware-override", Score: 8, Technique: techFirmware,
				Path: rel, Line: i + 1, Executable: val,
				Detail:   "VMware VM overrides guest BIOS/UEFI firmware with a file in a world-writable or hidden path",
				Evidence: key + "=" + val,
			})
		}
	}
	a.checkSensitiveVMShares(rel, vm)
}

func (a *audit) checkSensitiveVMShares(rel string, vm targets.VMInstall) {
	for _, sf := range vm.SharedFolders {
		hostPath := sf.HostPath
		// Strip fixture root prefix when auditing an offline root tree.
		if a.root != "/" && a.root != "" {
			cleanRoot := filepath.Clean(a.root)
			if strings.HasPrefix(hostPath, cleanRoot+string(filepath.Separator)) {
				hostPath = "/" + strings.TrimPrefix(filepath.ToSlash(strings.TrimPrefix(hostPath, cleanRoot)), "/")
			}
		}
		if !targets.IsSensitiveHostShare(hostPath) {
			continue
		}
		score := 6
		detail := "VM configuration exposes a sensitive host directory to the guest"
		if sf.Writable && (hostPath == "/" || hostPath == "/etc" || strings.HasPrefix(hostPath, "/etc/") ||
			hostPath == "/root" || strings.HasSuffix(hostPath, "/.ssh") || strings.Contains(hostPath, "/.ssh/")) {
			score = 8
			detail = "VM configuration mounts a critical host directory writable inside the guest"
		}
		a.add(Finding{
			Class: "persist.vm.sensitive-host-share", Score: score, Technique: techVirtualInst,
			Path: rel, Detail: detail,
			Evidence: vm.Hypervisor + ":" + vm.Name + " -> " + hostPath,
		})
	}
}

func isSuspiciousVMPath(p string) bool {
	if writablePath.MatchString(" " + p) {
		return true
	}
	clean := filepath.Clean(p)
	for _, pre := range []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/"} {
		if strings.HasPrefix(clean, pre) {
			return true
		}
	}
	return false
}
