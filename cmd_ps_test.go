package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/s-b-repo/cau/internal/report"
)

// S2-13: --respond with a fixture --proc-root signals live PIDs, so it
// warns on stderr and refuses without --allow-live-pids. The feature stays
// available behind the flag.
func TestPsRespondFixtureProcRootRequiresAllowLivePids(t *testing.T) {
	var out, errb bytes.Buffer
	code := cmdPs([]string{"--proc-root", t.TempDir(), "--respond", "stop"}, &out, &errb)
	if code != report.ExitUsage {
		t.Fatalf("code = %d, want usage (%d); stderr:\n%s", code, report.ExitUsage, errb.String())
	}
	if !strings.Contains(errb.String(), "--allow-live-pids") {
		t.Errorf("stderr = %q, want the --allow-live-pids instruction", errb.String())
	}
	if !strings.Contains(errb.String(), "[WARN]") || !strings.Contains(errb.String(), "live kernel") {
		t.Errorf("stderr = %q, want the live-kernel warning", errb.String())
	}
}

func TestPsRespondFixtureProcRootWithAllowLivePidsScans(t *testing.T) {
	var out, errb bytes.Buffer
	code := cmdPs([]string{"--proc-root", t.TempDir(), "--respond", "stop", "--allow-live-pids"}, &out, &errb)
	if code == report.ExitUsage {
		t.Fatalf("with --allow-live-pids the run was still refused as usage; stderr:\n%s", errb.String())
	}
	if !strings.Contains(errb.String(), "[WARN]") {
		t.Errorf("stderr = %q, want the live-kernel warning to still be printed", errb.String())
	}
}

// S2-04: cau-kernel resolves beside the running executable or in trusted
// directories — never a PATH plant.
func TestResolveKernelBinInIgnoresPATH(t *testing.T) {
	exeDir := t.TempDir()
	trusted := t.TempDir()
	evil := t.TempDir()
	write := func(dir string) string {
		p := filepath.Join(dir, "cau-kernel")
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	sibling := write(exeDir)
	trustedBin := write(trusted)
	write(evil)
	t.Setenv("PATH", evil)

	got, err := resolveKernelBinIn("cau-kernel", exeDir, []string{trusted})
	if err != nil || got != sibling {
		t.Errorf("sibling resolution = %q, %v; want %q", got, err, sibling)
	}
	got, err = resolveKernelBinIn("cau-kernel", t.TempDir(), []string{trusted})
	if err != nil || got != trustedBin {
		t.Errorf("trusted resolution = %q, %v; want %q", got, err, trustedBin)
	}
	if _, err := resolveKernelBinIn("cau-kernel", t.TempDir(), []string{t.TempDir()}); err == nil {
		t.Error("resolved a PATH plant; want a visible failure when sibling and trusted dirs have no cau-kernel")
	}
}
