package tradecraft

// Advanced evasion, direct syscalls, kernel/eBPF rootkit primitives,
// cross-platform ransomware behavior, and clipboard crypto-address clippers.

const (
	classSyscallEvasion = "tradecraft.evasion.etw-unhook-or-syscall"
	classKernelAbuse    = "tradecraft.kernel.ebpf-or-ptrace-inject"
	classRansomBehavior = "tradecraft.ransomware.encrypt-or-wipe"
	classCryptoClipper  = "tradecraft.clipper.wallet-hijack"
)

func init() {
	catalog[classSyscallEvasion] = catalogEntry{8, "T1562.001", "advanced Windows defense evasion: ETW patching, NTDLL unhooking, process hollowing/ghosting, or direct NT syscall injection"}
	catalog[classKernelAbuse] = catalogEntry{8, "T1014", "kernel or process-memory tampering primitive: malicious eBPF helper abuse (bpf_override_return / bpf_probe_write_user) or ptrace code injection"}
	catalog[classRansomBehavior] = catalogEntry{8, "T1486", "ransomware behavior: Time Machine/ZFS/Btrfs snapshot destruction or recursive file-encryption + ransom-extension loop"}
	catalog[classCryptoClipper] = catalogEntry{8, "T1056.001", "clipboard hijacker (clipper) matches cryptocurrency wallet addresses and overwrites the clipboard"}

	vectors = append(vectors, evasionAdvancedVectors...)
}

var evasionAdvancedVectors = []vector{
	// ── ETW patching, NTDLL unhooking, Process Hollowing / Ghosting, Direct NT Syscalls ──
	v(classSyscallEvasion, "", `\b(?:EtwEventWrite|NtTraceEvent)\b`,
		`(?:\bVirtualProtect\b|\bWriteProcessMemory\b|0x[cC]3\b|0x48\s*,\s*0x33\s*,\s*0x[cC]0)`).within(sameUnit),
	v(classSyscallEvasion, "ntdll.dll", `(?:\\KnownDlls\\ntdll\.dll|System32\\+ntdll\.dll)`,
		`(?:\.text\b[^\n]{0,160}VirtualProtect|VirtualProtect[^\n]{0,160}\.text\b|NtOpenSection[^\n]{0,160}MapViewOfFile)`).within(sameUnit),
	v(classSyscallEvasion, "ntunmapviewofsection", `\bNtUnmapViewOfSection\b`,
		`(?:\bSetThreadContext\b|\bNtSetContextThread\b)`, `\bResumeThread\b`).within(sameUnit),
	v(classSyscallEvasion, "ntcreatetransaction", `\bNtCreateTransaction\b`,
		`\bNtCreateSection\b`, `(?:\bNtCreateProcessEx\b|\bCreateProcessInternal)`).within(sameUnit),
	v(classSyscallEvasion, "ntallocatevirtualmemory", `\bNtAllocateVirtualMemory\b`,
		`\bNtWriteVirtualMemory\b`, `(?:\bNtCreateThreadEx\b|\bNtQueueApcThread\b)`).within(sameUnit),

	// ── eBPF Rootkit Helpers & Linux Ptrace Code Injection ──
	v(classKernelAbuse, "bpf_override_return", `\bbpf_override_return\s*\(`),
	v(classKernelAbuse, "bpf_probe_write_user", `\bbpf_probe_write_user\s*\(`,
		`(?:getdents64|sys_enter_|sys_exit_|kprobe|tracepoint|passwd|sudoers|authorized_keys)`).within(sameUnit),
	v(classKernelAbuse, "ptrace_poke", `\bPTRACE_POKE(?:TEXT|DATA)\b`,
		`(?:\bPTRACE_SETREGS\b|\bPTRACE_ATTACH\b)`).within(sameUnit),
	v(classKernelAbuse, "process_vm_writev", `\bprocess_vm_writev\s*\(`,
		`(?:\bPTRACE_ATTACH\b|\bshellcode\b|/proc/\S+/maps)`).within(sameUnit),

	// ── Cross-Platform Ransomware Snapshot Destruction & Encryption Loops ──
	v(classRansomBehavior, "tmutil", `\btmutil\b[^\n]{0,80}(?:deletelocalsnapshots\b|disable\b)`),
	v(classRansomBehavior, "zfs", `\bzfs\b[^\n]{0,80}\bdestroy\s+-[rRf]+\b`, `(?:\bxargs\b|\bfor\s+|\bwhile\s+|@)`).within(sameUnit),
	v(classRansomBehavior, "btrfs", `\bbtrfs\b[^\n]{0,60}\bsubvolume\s+delete\b`, `(?:\bxargs\b|\bfor\s+|\bwhile\s+|\.snapshots)`).within(sameUnit),
	v(classRansomBehavior, "", `(?:\bos\.walk\s*\(|\bGet-ChildItem\b[^\n]{0,80}-Recurse\b|\bfilepath\.Walk\s*\()`,
		`(?:\bAES\b|\bFernet\b|\bChaCha20\b|\bRijndaelManaged\b|\bAesManaged\b)`,
		`(?:\.locked\b|\.encrypted\b|\.crypt\b|\.ransom\b|README_DECRYPT|HOW_TO_DECRYPT|YOUR FILES HAVE BEEN ENCRYPTED)`).within(sameUnit),

	// ── Clipboard Crypto-Address Hijacker (Clipper) ──
	v(classCryptoClipper, "", `(?:\bSetClipboardData\b|\bSet-Clipboard\b|\bpyperclip\.copy\b|\bpbcopy\b|\bxclip\s+-selection\s+clipboard\b|\bclipboard\.writeText\b)`,
		`(?:\bbc1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{20,}|\^?\[13\]\[a-km-zA-HJ-NP-Z1-9\]\{25,34\}|\^?0x\[a-fA-F0-9\]\{40\}|\^?4\[0-9AB\]\[1-9A-HJ-NP-Za-km-z\]\{93\})`).within(sameUnit),
}
