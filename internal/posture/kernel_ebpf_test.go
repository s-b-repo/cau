package posture

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckKernelGuardReadyAndRemediation(t *testing.T) {
	dir := t.TempDir()
	btf := filepath.Join(dir, "vmlinux")
	lsm := filepath.Join(dir, "lsm")
	bpffs := filepath.Join(dir, "bpf")
	pinDir := filepath.Join(bpffs, "cau-kernel")
	binPath := filepath.Join(dir, "cau-kernel")
	objDir := filepath.Join(dir, "objs")
	events := filepath.Join(dir, "kernel-events.jsonl")

	// Empty synthetic host: not ready, returns concrete remediation hints.
	missing := CheckKernelGuard(KernelGuardRoots{
		BTFPath:       btf,
		LSMPath:       lsm,
		BPFFSRoot:     bpffs,
		BPFFSPinDir:   pinDir,
		EventsLogPath: events,
		BinaryPaths:   []string{binPath},
		ObjectDirs:    []string{objDir},
	})
	if missing.Ready {
		t.Fatal("expected unprovisioned host not ready")
	}
	if len(missing.Remediation) < 4 {
		t.Fatalf("expected remediation hints, got %v", missing.Remediation)
	}

	// Provision BTF, LSM without bpf -> still not ready, suggests GRUB lsm=...,bpf.
	if err := os.WriteFile(btf, []byte("btf"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lsm, []byte("lockdown,capability,yama,apparmor\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(pinDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pinDir, "netshell"), []byte("pin"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(objDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(objDir, "lsm_fileopen.bpf.o"), []byte("elf"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(events, []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	noBPF := CheckKernelGuard(KernelGuardRoots{
		BTFPath:         btf,
		LSMPath:         lsm,
		BPFFSRoot:       bpffs,
		BPFFSPinDir:     pinDir,
		EventsLogPath:   events,
		BinaryPaths:     []string{binPath},
		ObjectDirs:      []string{objDir},
		BPFFSMountCheck: func(string) bool { return true },
	})
	if noBPF.Ready || noBPF.BPFLSMEnabled {
		t.Fatalf("expected BPFLSMEnabled=false without bpf in lsm: %+v", noBPF)
	}
	joined := strings.Join(noBPF.Remediation, "\n")
	if !strings.Contains(joined, "lsm=lockdown,capability,yama,apparmor,bpf") {
		t.Fatalf("expected exact GRUB lsm remediation, got %q", joined)
	}

	// Enable bpf in LSM -> still not ready if bpffs is just a plain directory.
	if err := os.WriteFile(lsm, []byte("lockdown,capability,yama,apparmor,bpf\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	unmounted := CheckKernelGuard(KernelGuardRoots{
		BTFPath:       btf,
		LSMPath:       lsm,
		BPFFSRoot:     bpffs,
		BPFFSPinDir:   pinDir,
		EventsLogPath: events,
		BinaryPaths:   []string{binPath},
		ObjectDirs:    []string{objDir},
	})
	if unmounted.Ready || unmounted.BPFFSMounted {
		t.Fatalf("expected plain directory not to count as mounted bpffs: %+v", unmounted)
	}
	ready := CheckKernelGuard(KernelGuardRoots{
		BTFPath:         btf,
		LSMPath:         lsm,
		BPFFSRoot:       bpffs,
		BPFFSPinDir:     pinDir,
		EventsLogPath:   events,
		BinaryPaths:     []string{binPath},
		ObjectDirs:      []string{objDir},
		BPFFSMountCheck: func(string) bool { return true },
	})
	if !ready.Ready || !ready.GuardPinned || !ready.EventsLogPresent || len(ready.BPFObjects) != 1 {
		t.Fatalf("expected Ready=true, got %+v", ready)
	}

	// Explicit # CONFIG_FUNCTION_TRACER is not set (e.g. Alpine linux-virt) must fail readiness.
	noFtraceCfg := filepath.Join(dir, "config-alpine-virt")
	if err := os.WriteFile(noFtraceCfg, []byte("CONFIG_BPF_LSM=y\n# CONFIG_FUNCTION_TRACER is not set\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	noFtrace := CheckKernelGuard(KernelGuardRoots{
		BTFPath:           btf,
		LSMPath:           lsm,
		BPFFSRoot:         bpffs,
		BPFFSPinDir:       pinDir,
		EventsLogPath:     events,
		BinaryPaths:       []string{binPath},
		ObjectDirs:        []string{objDir},
		KernelConfigPaths: []string{noFtraceCfg},
		BPFFSMountCheck:   func(string) bool { return true },
	})
	if noFtrace.Ready || noFtrace.FunctionTracerEnabled == nil || *noFtrace.FunctionTracerEnabled {
		t.Fatalf("expected Ready=false when CONFIG_FUNCTION_TRACER is unset: %+v", noFtrace)
	}
	if !strings.Contains(strings.Join(noFtrace.Remediation, "\n"), "CONFIG_FUNCTION_TRACER=y") {
		t.Fatalf("expected CONFIG_FUNCTION_TRACER remediation, got %v", noFtrace.Remediation)
	}

	okFtraceCfg := filepath.Join(dir, "config-debian")
	if err := os.WriteFile(okFtraceCfg, []byte("CONFIG_BPF_LSM=y\nCONFIG_FUNCTION_TRACER=y\nCONFIG_DYNAMIC_FTRACE=y\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	okFtrace := CheckKernelGuard(KernelGuardRoots{
		BTFPath:           btf,
		LSMPath:           lsm,
		BPFFSRoot:         bpffs,
		BPFFSPinDir:       pinDir,
		EventsLogPath:     events,
		BinaryPaths:       []string{binPath},
		ObjectDirs:        []string{objDir},
		KernelConfigPaths: []string{okFtraceCfg},
		BPFFSMountCheck:   func(string) bool { return true },
	})
	if !okFtrace.Ready || okFtrace.FunctionTracerEnabled == nil || !*okFtrace.FunctionTracerEnabled {
		t.Fatalf("expected Ready=true with CONFIG_FUNCTION_TRACER=y: %+v", okFtrace)
	}
}
