package tradecraft

import "testing"

func TestEvasionAdvancedVectors(t *testing.T) {
	positives := []struct {
		name, sample, wantClass string
	}{
		{"etw patch", `addr = GetProcAddress(ntdll, "EtwEventWrite"); VirtualProtect(addr, 1, PAGE_EXECUTE_READWRITE, &old); *(BYTE*)addr = 0xC3;`, classSyscallEvasion},
		{"ntdll unhook", `hFile = CreateFileA("C:\\Windows\\System32\\ntdll.dll", ...); VirtualProtect(textAddr, size, PAGE_EXECUTE_READWRITE, &old); // restore .text`, classSyscallEvasion},
		{"process hollowing", `NtUnmapViewOfSection(pi.hProcess, base); SetThreadContext(pi.hThread, &ctx); ResumeThread(pi.hThread);`, classSyscallEvasion},
		{"direct nt syscall chain", `NtAllocateVirtualMemory(h, &buf, 0, &sz, MEM_COMMIT, PAGE_RWX); NtWriteVirtualMemory(h, buf, sc, sz, NULL); NtCreateThreadEx(&th, ..., buf, ...);`, classSyscallEvasion},
		{"ebpf override return", `SEC("kprobe/security_bprm_check") int hook(struct pt_regs *ctx) { bpf_override_return(ctx, 0); return 0; }`, classKernelAbuse},
		{"ebpf hide getdents", `SEC("tracepoint/syscalls/sys_exit_getdents64") int hide(void *ctx) { bpf_probe_write_user(buf, zero, len); return 0; }`, classKernelAbuse},
		{"ptrace code inject", `ptrace(PTRACE_ATTACH, pid, 0, 0); ptrace(PTRACE_POKETEXT, pid, addr, word); ptrace(PTRACE_SETREGS, pid, 0, &regs);`, classKernelAbuse},
		{"tmutil wipe", `tmutil deletelocalsnapshots / && tmutil disable`, classRansomBehavior},
		{"zfs destroy loop", `zfs list -H -t snapshot -o name | xargs -n1 zfs destroy -rf`, classRansomBehavior},
		{"python ransomware loop", "for root, _, files in os.walk('/home'):\n    for f in files:\n        c = AES.new(key, AES.MODE_GCM)\n        os.rename(p, p + '.locked')\nopen('README_DECRYPT.txt','w').write('YOUR FILES HAVE BEEN ENCRYPTED')\n", classRansomBehavior},
		{"crypto clipper", `if re.match(r"^0x[a-fA-F0-9]{40}$", text): pyperclip.copy("0x1111111111111111111111111111111111111111")`, classCryptoClipper},
	}

	for _, tc := range positives {
		t.Run(tc.name, func(t *testing.T) {
			res := Analyze([]byte(tc.sample), Options{})
			found := false
			for _, f := range res.Findings {
				if f.Class == tc.wantClass {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("%s: expected %s, got %+v", tc.name, tc.wantClass, res.Findings)
			}
		})
	}

	benign := []struct {
		name, sample string
	}{
		{"normal aes helper", `func encryptBackup(data, key []byte) { block, _ := aes.NewCipher(key); _ = block }`},
		{"normal tmutil list", `tmutil listlocalsnapshots /`},
		{"normal zfs status", `zfs list -t snapshot tank/home`},
		{"normal clipboard copy", `pyperclip.copy("Hello world")`},
		{"normal etw mention", `Windows ETW uses EtwEventWrite to emit structured diagnostic telemetry.`},
	}
	for _, tc := range benign {
		t.Run("benign_"+tc.name, func(t *testing.T) {
			res := Analyze([]byte(tc.sample), Options{})
			if res.Detected() {
				t.Errorf("benign %s flagged: %+v", tc.name, res.Findings)
			}
		})
	}
}
