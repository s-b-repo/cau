package pqicmp

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/s-b-repo/cau/internal/procscan"
)

type fakeOps struct {
	quarantined []string
	isolated    []string
	killed      []int
	killErr     error
}

func (f *fakeOps) Quarantine(_ context.Context, cmd SeriousCommand) (string, error) {
	f.quarantined = append(f.quarantined, cmd.Artifact)
	return "quarantined " + cmd.Artifact, nil
}

func (f *fakeOps) Isolate(_ context.Context, cmd SeriousCommand) (string, error) {
	f.isolated = append(f.isolated, cmd.Artifact)
	return "isolated " + cmd.Artifact, nil
}

func (f *fakeOps) Kill(_ context.Context, pid int, _ uint64, _ string, _ SeriousCommand) (string, error) {
	f.killed = append(f.killed, pid)
	if f.killErr != nil {
		return "", f.killErr
	}
	return "killed", nil
}

// S2-03: the executor routes through the ops seam with the command's target,
// and a payload with no usable target fails — never reports executed.
func TestAgentExecutorRoutesThroughOps(t *testing.T) {
	ctx := context.Background()
	allowPath := filepath.Join(t.TempDir(), "allowlist.jsonl")

	fake := &fakeOps{}
	exec := agentExecutor(allowPath, fake)
	status, _ := exec(ctx, SeriousCommand{CommandID: "c1", Action: PermCommandQuarantine, Artifact: "/tmp/sample/evil.bin"})
	if status != "executed" || len(fake.quarantined) != 1 || fake.quarantined[0] != "/tmp/sample/evil.bin" {
		t.Fatalf("quarantine: status=%q quarantined=%v", status, fake.quarantined)
	}
	status, _ = exec(ctx, SeriousCommand{CommandID: "c2", Action: PermCommandIsolate, Artifact: "203.0.113.9"})
	if status != "executed" || len(fake.isolated) != 1 || fake.isolated[0] != "203.0.113.9" {
		t.Fatalf("isolate: status=%q isolated=%v", status, fake.isolated)
	}
	status, _ = exec(ctx, SeriousCommand{CommandID: "c3", Action: PermCommandKill, Artifact: "4242"})
	if status != "executed" || len(fake.killed) != 1 || fake.killed[0] != 4242 {
		t.Fatalf("kill: status=%q killed=%v", status, fake.killed)
	}
}

func TestAgentExecutorMissingTargetFails(t *testing.T) {
	ctx := context.Background()
	fake := &fakeOps{}
	exec := agentExecutor(filepath.Join(t.TempDir(), "allowlist.jsonl"), fake)
	for _, cmd := range []SeriousCommand{
		{CommandID: "q", Action: PermCommandQuarantine, Artifact: ""},
		{CommandID: "i", Action: PermCommandIsolate, Artifact: "  "},
		{CommandID: "k", Action: PermCommandKill, Artifact: "not-a-pid"},
		{CommandID: "k2", Action: PermCommandKill, Artifact: ""},
		{CommandID: "k3", Action: PermCommandKill, Artifact: "1"}, // PID 1 is protected
	} {
		status, detail := exec(ctx, cmd)
		if status != "failed" {
			t.Errorf("%s (%s %q): status=%q detail=%q, want failed", cmd.CommandID, cmd.Action, cmd.Artifact, status, detail)
		}
	}
	if len(fake.quarantined)+len(fake.isolated)+len(fake.killed) != 0 {
		t.Errorf("ops were called for targetless commands: q=%v i=%v k=%v", fake.quarantined, fake.isolated, fake.killed)
	}
	// No ops at all fails closed too (the old fake executor said executed).
	status, _ := agentExecutor(filepath.Join(t.TempDir(), "allowlist.jsonl"), nil)(ctx,
		SeriousCommand{Action: PermCommandQuarantine, Artifact: "/tmp/x"})
	if status != "failed" {
		t.Errorf("nil-ops quarantine status=%q, want failed", status)
	}
}

// S2-03: an identity mismatch reported by the operator is a failed receipt.
func TestAgentExecutorKillMismatchFails(t *testing.T) {
	fake := &fakeOps{killErr: errors.New("kill refused: pid 4242 start ticks mismatch")}
	exec := agentExecutor(filepath.Join(t.TempDir(), "allowlist.jsonl"), fake)
	status, detail := exec(context.Background(), SeriousCommand{
		CommandID: "k", Action: PermCommandKill, Artifact: "pid:4242:start:999:comm:bash",
	})
	if status != "failed" || !strings.Contains(detail, "refused") {
		t.Fatalf("kill mismatch: status=%q detail=%q, want failed+refused", status, detail)
	}
}

func TestVerifyKillIdentity(t *testing.T) {
	live := procscan.Process{PID: 4242, Comm: "bash", StartTicks: 111}
	if err := verifyKillIdentity(4242, 111, "bash", live); err != nil {
		t.Errorf("matching identity refused: %v", err)
	}
	if err := verifyKillIdentity(4242, 999, "bash", live); err == nil {
		t.Error("start-ticks mismatch accepted, want refusal")
	}
	if err := verifyKillIdentity(4242, 111, "sh", live); err == nil {
		t.Error("comm mismatch accepted, want refusal")
	}
	if err := verifyKillIdentity(4242, 0, "", live); err != nil {
		t.Errorf("no expectations given should pass the identity check: %v", err)
	}
}

func TestParseKillTargetForms(t *testing.T) {
	for _, c := range []struct {
		in      string
		pid     int
		start   uint64
		comm    string
		wantErr bool
	}{
		{"4242", 4242, 0, "", false},
		{"pid:4242", 4242, 0, "", false},
		{"pid:4242:start:777", 4242, 777, "", false},
		{"pid:4242:start:777:comm:bash", 4242, 777, "bash", false},
		{"pid=4242,startticks=777,comm=bash", 4242, 777, "bash", false},
		{"", 0, 0, "", true},
		{"bash", 0, 0, "", true},
		{"pid:0", 0, 0, "", true},
		{"pid:-3", 0, 0, "", true},
	} {
		pid, start, comm, err := parseKillTarget(c.in)
		if c.wantErr {
			if err == nil {
				t.Errorf("parseKillTarget(%q) succeeded, want error", c.in)
			}
			continue
		}
		if err != nil || pid != c.pid || start != c.start || comm != c.comm {
			t.Errorf("parseKillTarget(%q) = %d %d %q %v, want %d %d %q", c.in, pid, start, comm, err, c.pid, c.start, c.comm)
		}
	}
}

// The real operator moves the target file into the vault for real.
func TestRealOpsQuarantineMovesFile(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "evil.bin")
	if err := os.WriteFile(target, []byte("payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	ops := &realAgentOps{quarantineDir: filepath.Join(dir, "vault"), procRoot: "/proc"}
	detail, err := ops.Quarantine(context.Background(), SeriousCommand{CommandID: "c9", Artifact: target, Reason: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(detail, "quarantined") {
		t.Errorf("detail = %q", detail)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Errorf("target still at its original path (stat err = %v), want moved into the vault", err)
	}
	// A missing target is an error the executor reports as failed.
	if _, err := ops.Quarantine(context.Background(), SeriousCommand{Artifact: filepath.Join(dir, "nope")}); err == nil {
		t.Error("quarantining a missing file succeeded, want error")
	}
	// A non-IP isolate target is refused before any firewall work.
	if _, err := ops.Isolate(context.Background(), SeriousCommand{Artifact: "not-an-ip"}); err == nil {
		t.Error("isolate of a non-IP artifact succeeded, want refusal")
	}
}
