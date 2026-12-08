package tradecraft

// Removable-media autorun.inf abuse and malicious VM hypervisor configuration
// (QEMU/libvirt command-line injection, sensitive host-share exposure) vectors.

const (
	classRemovableAutorun = "tradecraft.removable.autorun-inf"
	classVMConfigAbuse    = "tradecraft.vm.config-abuse"
)

func init() {
	catalog[classRemovableAutorun] = catalogEntry{8, "T1091", "removable-media autorun.inf launches a LOLBin, script interpreter, or hidden payload"}
	catalog[classVMConfigAbuse] = catalogEntry{8, "T1546", "VM configuration injects arbitrary host commands/libraries (QEMU commandline hook) or exposes a critical host tree writable to a guest"}

	vectors = append(vectors, removableVMVectors...)
}

var removableVMVectors = []vector{
	// ── Removable media autorun.inf abuse (T1091) ──
	// Guarded by [autorun so benign INI/script files never match. Requires a
	// hostile execution directive (LOLBin, script file, or hidden path) so
	// benign software CDs with open=setup.exe stay clean.
	v(classRemovableAutorun, "[autorun",
		`(?im)^\s*\[autorun(?:\.[A-Za-z0-9_]+)?\]`,
		`(?im)^\s*(?:open|shellexecute|shell\\[^=\r\n]+\\command)\s*=\s*(?:["']?\.[A-Za-z0-9_]|[^\r\n]*(?:[\\/]\.[A-Za-z0-9_]|\b(?:powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin)(?:\.exe)?\b|\.(?:vbs|vbe|js|jse|ps1|bat|cmd|hta|scr|pif|wsf|lnk)\b))`,
	).within(sameUnit),

	// ── Libvirt / QEMU domain XML arbitrary host execution / LD_PRELOAD ──
	v(classVMConfigAbuse, "qemu:commandline",
		`(?i)<qemu:commandline\b`,
		`(?i)(?:LD_PRELOAD|script=/(?:tmp|var/tmp|dev/shm)/|chardev\b[^\n]{0,80}\b(?:pipe|exec):|/etc/shadow)`,
	).within(sameUnit),

	// ── VirtualBox / VMware critical host-tree writable shared folder ──
	v(classVMConfigAbuse, "sharedfolder",
		`(?i)<SharedFolder\b[^>]*\bhostPath=["'](?:/|/etc(?:/[^"']*)?|/root(?:/[^"']*)?|/home/[^/"']+/.ssh(?:/[^"']*)?)["'][^>]*\bwritable=["']true["']`,
	),
	v(classVMConfigAbuse, "sharedfolder",
		`(?i)sharedFolder\d+\.hostPath\s*=\s*"(?:/|/etc(?:/[^"]*)?|/root(?:/[^"]*)?|/home/[^/"']+/.ssh(?:/[^"]*)?)"`,
		`(?i)sharedFolder\d+\.writeAccess\s*=\s*"true"`,
	).within(sameUnit),
}
