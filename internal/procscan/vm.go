package procscan

import (
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/s-b-repo/cau/internal/targets"
)

var (
	qemuVirtfsPathRe = regexp.MustCompile(`(?:^|[\s,])path=([^\s,"']+)`)
	qemuSMBRe        = regexp.MustCompile(`(?:^|[\s,])smb=([^\s,"']+)`)
	qemuScriptRe     = regexp.MustCompile(`(?:^|[\s,])(?:script|downscript)=([^\s,"']+)`)
	qemuFileArgRe    = regexp.MustCompile(`(?:^|[\s,])file=([^\s,"']+)`)
)

func isVMHypervisor(comm, exe string) bool {
	c := strings.ToLower(comm)
	e := strings.ToLower(baseName(strings.TrimSuffix(exe, " (deleted)")))
	for _, name := range []string{c, e} {
		if name == "" {
			continue
		}
		if strings.HasPrefix(name, "qemu-system-") || name == "qemu-kvm" || name == "qemu" ||
			name == "vboxheadless" || name == "virtualboxvm" || name == "vmware-vmx" {
			return true
		}
	}
	return false
}

// vmFindings detects hostile or covert VM hypervisor execution (ATT&CK T1564.006):
//   - hypervisor executable itself running from a dropzone or hidden path
//   - covert headless VM exposing a critical host tree (/, /etc, /root) via
//     virtfs/fsdev/smb (the Ragnar Locker / Maze hidden-VM ransomware technique)
//   - VM running a disk image from /tmp, /var/tmp, /dev/shm, or a hidden path
//   - QEMU network tap script/downscript pointing to a dropzone or hidden script
func vmFindings(rp rawProc) ([]Finding, []string) {
	if !isVMHypervisor(rp.comm, rp.exeTarget) {
		return nil, nil
	}
	var out []Finding
	payloadSet := make(map[string]struct{})
	addPayload := func(p string) {
		p = filepath.Clean(p)
		if filepath.IsAbs(p) && len(payloadSet) < 8 {
			payloadSet[p] = struct{}{}
		}
	}

	cleanExe := strings.TrimSuffix(rp.exeTarget, " (deleted)")
	if cleanExe != "" && suspiciousPath(cleanExe) {
		out = append(out, Finding{
			Class: "procscan.vm.dropzone-hypervisor", Score: 8, Technique: techVirtualInst,
			Detail:   "a VM hypervisor executable is running from a world-writable or hidden path",
			Evidence: trunc(cleanExe, 160),
		})
	}

	lowerCmd := strings.ToLower(rp.cmdline)
	headless := strings.EqualFold(rp.comm, "vboxheadless") ||
		strings.Contains(lowerCmd, "-nographic") ||
		strings.Contains(lowerCmd, "-display none") ||
		strings.Contains(lowerCmd, "-display=none") ||
		strings.Contains(lowerCmd, "-daemonize")

	// Check virtfs/fsdev/smb host mounts for sensitive host paths.
	var sensitiveHostMount string
	for _, re := range []*regexp.Regexp{qemuVirtfsPathRe, qemuSMBRe} {
		for _, m := range re.FindAllStringSubmatch(rp.cmdline, 16) {
			hp := filepath.Clean(m[1])
			if targets.IsSensitiveHostShare(hp) {
				sensitiveHostMount = hp
				break
			}
		}
		if sensitiveHostMount != "" {
			break
		}
	}
	if sensitiveHostMount != "" {
		score := 6
		detail := "VM hypervisor exposes a sensitive host directory to the guest"
		if headless {
			score = 8
			detail = "headless VM hypervisor exposes a critical host directory to the guest (covert virtual instance)"
		}
		out = append(out, Finding{
			Class: "procscan.vm.covert-host-mount", Score: score, Technique: techVirtualInst,
			Detail:   detail,
			Evidence: trunc(sensitiveHostMount+" "+rp.cmdline, 160),
		})
	}

	// Check QEMU network hook scripts (script=/tmp/..., downscript=...).
	for _, m := range qemuScriptRe.FindAllStringSubmatch(rp.cmdline, 8) {
		script := strings.TrimSpace(m[1])
		if script == "" || strings.EqualFold(script, "no") {
			continue
		}
		if suspiciousPath(script) {
			addPayload(script)
			out = append(out, Finding{
				Class: "procscan.vm.hostile-hook", Score: 8, Technique: techEventExec,
				Detail:   "VM hypervisor invokes a network hook script in a world-writable or hidden path",
				Evidence: trunc(script, 160),
			})
			break
		}
	}

	// Check for headless VM booting a disk image from a dropzone (/dev/shm, /tmp, hidden dir).
	if headless {
		for _, m := range qemuFileArgRe.FindAllStringSubmatch(rp.cmdline, 8) {
			fp := strings.TrimSpace(m[1])
			if fp == "" {
				continue
			}
			if strings.HasPrefix(fp, "/dev/shm/") || strings.HasPrefix(fp, "/run/shm/") || isHiddenVMImagePath(fp) {
				out = append(out, Finding{
					Class: "procscan.vm.dropzone-image", Score: 8, Technique: techVirtualInst,
					Detail:   "headless VM boots a disk image from shared memory or a hidden directory",
					Evidence: trunc(fp, 160),
				})
				break
			}
		}
	}

	payloads := make([]string, 0, len(payloadSet))
	for p := range payloadSet {
		payloads = append(payloads, p)
	}
	sort.Strings(payloads)
	return out, payloads
}

func isHiddenVMImagePath(p string) bool {
	if !strings.HasPrefix(p, "/") {
		return false
	}
	norm := filepath.Clean(p)
	// Ignore standard dotfiles dirs used by libvirt/boxes/virtualbox.
	for _, allowed := range []string{"/.local/share/libvirt/", "/.local/share/gnome-boxes/", "/.config/libvirt/", "/.config/VirtualBox/"} {
		if strings.Contains(norm, allowed) {
			after := norm[strings.Index(norm, allowed)+len(allowed):]
			return strings.HasPrefix(after, ".") || strings.Contains(after, "/.")
		}
	}
	return strings.Contains(norm, "/.")
}
