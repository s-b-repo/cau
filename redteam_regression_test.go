package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/s-b-repo/cau/internal/correlate"
	"github.com/s-b-repo/cau/internal/peeler"
	"github.com/s-b-repo/cau/internal/procscan"
	"github.com/s-b-repo/cau/internal/targets"
	"github.com/s-b-repo/cau/scanner/static"
)

// TestRedTeamF6VMDiskExtensionMasquerade ensures a >16 MiB executable disguised
// with a VM disk extension (.vmdk) is NOT skipped as a VM disk blob, while a
// real VMDK magic header is recognized.
func TestRedTeamF6VMDiskExtensionMasquerade(t *testing.T) {
	dir := t.TempDir()
	const largeSize = 17 << 20

	fake := filepath.Join(dir, "implant.vmdk")
	elfHdr := make([]byte, 512)
	copy(elfHdr, []byte("\x7fELF\x02\x01\x01\x00"))
	if err := os.WriteFile(fake, elfHdr, 0o600); err != nil {
		t.Fatal(err)
	}
	if targets.IsVerifiedVMDiskBlob(fake, largeSize) {
		t.Fatal("ELF disguised with .vmdk extension was misclassified as a VM disk blob")
	}

	realVMDK := filepath.Join(dir, "disk.vmdk")
	vmdkHdr := make([]byte, 512)
	copy(vmdkHdr, []byte("KDMV"))
	if err := os.WriteFile(realVMDK, vmdkHdr, 0o600); err != nil {
		t.Fatal(err)
	}
	if !targets.IsVerifiedVMDiskBlob(realVMDK, largeSize) {
		t.Fatal("genuine KDMV .vmdk header was not recognized as a VM disk blob")
	}
}

// TestRedTeamF7PaddedBase64Peel verifies the peeler scans past 256 KiB of
// binary filler (up to 4 MiB) to uncover an embedded encoded executable.
func TestRedTeamF7PaddedBase64Peel(t *testing.T) {
	// Synthetic minimal 64-byte ELF header encoded in base64, placed after
	// 512 KiB of non-ASCII binary filler.
	elf := make([]byte, 64)
	copy(elf, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0})
	elf[16] = 2 // ET_EXEC
	elf[18] = 62
	encoded := base64.StdEncoding.EncodeToString(elf)

	var buf bytes.Buffer
	filler := bytes.Repeat([]byte{0x00, 0xff, 0x01, 0xfe}, (512<<10)/4)
	buf.Write(filler)
	buf.WriteString("\n")
	buf.WriteString(encoded)
	buf.WriteString("\n")

	p := peeler.New(peeler.WithLeaves(4096))
	res := p.Peel(context.Background(), buf.Bytes())
	if len(res.Chains) == 0 && len(res.Leaves) == 0 {
		t.Fatalf("peeler missed base64-encoded ELF after 512 KiB binary filler: %+v", res)
	}
}

// TestRedTeamF8FormatMismatch ensures an executable masquerading under a
// benign text extension emits format.mismatch.
func TestRedTeamF8FormatMismatch(t *testing.T) {
	elf := make([]byte, 64)
	copy(elf, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0})
	res := static.Analyze(elf, static.Options{FilePath: "/tmp/readme.txt"})
	found := false
	for _, a := range res.Anomalies {
		if a.Class == "format.mismatch" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected format.mismatch for ELF named readme.txt, got %+v", res.Anomalies)
	}
}

// TestRedTeamF10ExecMemfdAndLDAudit verifies procscan flags executable memfd
// mappings (dlopen-from-memfd) and LD_AUDIT process injection.
func TestRedTeamF10ExecMemfdAndLDAudit(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux /proc layout test")
	}
	procRoot := t.TempDir()
	pidDir := filepath.Join(procRoot, "4242")
	if err := os.MkdirAll(filepath.Join(pidDir, "fd"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "comm"), []byte("worker\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "cmdline"), []byte("/usr/bin/worker\x00"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "stat"), []byte("4242 (worker) S 1 4242 4242 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 12345 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/bin/true", filepath.Join(pidDir, "exe")); err != nil {
		t.Fatal(err)
	}
	maps := "7f0000001000-7f0000005000 r-xp 00000000 00:01 9999 /memfd:stage2 (deleted)\n"
	if err := os.WriteFile(filepath.Join(pidDir, "maps"), []byte(maps), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "environ"), []byte("PATH=/usr/bin\x00LD_AUDIT=/tmp/hook.so\x00"), 0o644); err != nil {
		t.Fatal(err)
	}

	res := procscan.Scan(procscan.Options{ProcRoot: procRoot, Threshold: 4})
	gotMemfd, gotAudit := false, false
	for _, p := range res.Flagged {
		for _, f := range p.Findings {
			if f.Class == "procscan.hook.memfd-library" {
				gotMemfd = true
			}
			if f.Class == "procscan.hook.ld-audit" {
				gotAudit = true
			}
		}
	}
	if !gotMemfd || !gotAudit {
		t.Fatalf("expected memfd-library=%v and ld-audit=%v findings, got %+v", gotMemfd, gotAudit, res.Flagged)
	}
}

// TestRedTeamF12OrthogonalLayersAndCrossHostHashes verifies process sub-layers
// separate orthogonal evidence and correlate joins across hosts by SHA-256
// without permitting remote signals to authorize local response actions.
func TestRedTeamF12OrthogonalLayersAndCrossHostHashes(t *testing.T) {
	if procEvidenceLayer("procscan.fileless.memfd") == procEvidenceLayer("procscan.hook.ld-audit") {
		t.Fatal("fileless and hook process classes should map to distinct orthogonal evidence layers")
	}
	if procEvidenceLayer("procscan.masquerade.kthread") == procEvidenceLayer("procscan.hook.ld-audit") {
		t.Fatal("masquerade and hook process classes should map to distinct orthogonal evidence layers")
	}

	const sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	sigs := []correlate.Signal{
		{
			Layer:      correlate.LayerFile,
			Class:      "yara.implant",
			Score:      9,
			Live:       true,
			Definitive: true,
			Host:       "peer-host-2",
			Files:      []string{"/tmp/peer-drop"},
			FileHashes: []string{sha},
		},
		{
			Layer:      correlate.LayerProcess,
			Class:      "procscan.cmdline.suspicious",
			Score:      5,
			PID:        777,
			StartTicks: 9001,
			Files:      []string{"/tmp/local-copy"},
			FileHashes: []string{sha},
		},
	}
	incs := correlate.Build(sigs)
	if len(incs) != 1 {
		t.Fatalf("expected 1 cross-host hash-joined incident, got %d", len(incs))
	}
	if !incs[0].Confirmed {
		t.Fatal("expected remote definitive hash match + local corroboration to confirm incident")
	}
	if !strings.Contains(strings.Join(incs[0].Hosts, ","), "peer-host-2") {
		t.Errorf("expected peer-host-2 in incident hosts, got %v", incs[0].Hosts)
	}
	// Remote-only file path must NEVER be scheduled for local quarantine.
	plan := correlate.PlanFor(incs[0])
	for _, q := range plan.Quarantine {
		if q == "/tmp/peer-drop" {
			t.Fatalf("remote file path leaked into local quarantine plan: %+v", plan)
		}
	}
}

// Self-protection: the defender must never quarantine or kernel-block its own
// running executable, even when invoked from a temp directory or when test
// binaries embed YARA/tradecraft fixtures.
func TestRedTeamSelfExecutableNeverQuarantined(t *testing.T) {
	selfExe, err := os.Executable()
	if err != nil || selfExe == "" {
		t.Skip("os.Executable unavailable")
	}
	if !isSelfExecutable(selfExe) {
		t.Fatalf("isSelfExecutable(%q) = false, want true", selfExe)
	}
	other := filepath.Join(t.TempDir(), "other.bin")
	if err := os.WriteFile(other, []byte("not-self"), 0o600); err != nil {
		t.Fatal(err)
	}
	if isSelfExecutable(other) {
		t.Fatalf("isSelfExecutable(%q) = true, want false", other)
	}
	d := &defender{store: filepath.Join(t.TempDir(), "vault")}
	outcome, retryable := d.quarantineFileChecked(selfExe, correlate.Incident{ID: "self-test"})
	if retryable {
		t.Fatalf("refusing self-quarantine should not be retryable: %q", outcome)
	}
	if !strings.Contains(outcome, "refusing to quarantine the running agent binary") {
		t.Fatalf("unexpected outcome for self-executable quarantine: %q", outcome)
	}
	if _, err := os.Stat(selfExe); err != nil {
		t.Fatalf("self executable missing after quarantine attempt: %v", err)
	}
}
