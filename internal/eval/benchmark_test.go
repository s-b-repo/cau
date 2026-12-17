package eval

import (
	"strings"
	"testing"
	"time"
)

func TestComputeBenchmarkAndBudgetGates(t *testing.T) {
	samples := []BenchmarkSample{
		{Path: "/usr/bin/ls", Label: "benign", Format: "elf", SizeBytes: 140000, Verdict: "clean", Score: 0, Duration: 800 * time.Microsecond},
		{Path: "/usr/bin/curl", Label: "benign", Format: "elf", SizeBytes: 250000, Verdict: "clean", Score: 4, Detectors: []string{"heuristic"}, Duration: 1200 * time.Microsecond},
		{Path: "/usr/share/foo.sh", Label: "benign", Format: "script", SizeBytes: 4096, Verdict: "suspicious", Score: 6, Detectors: []string{"tradecraft:curl-pipe"}, Duration: 500 * time.Microsecond},
		{Path: "/mal/lokibot/a.exe", Label: "malicious", Family: "lokibot", Format: "pe", SizeBytes: 64000, Verdict: "malicious", Score: 10, Detectors: []string{"yara:lokibot"}, Duration: 2000 * time.Microsecond},
		{Path: "/mal/lokibot/b.exe", Label: "malicious", Family: "lokibot", Format: "pe", SizeBytes: 64000, Verdict: "clean", Score: 0, Duration: 900 * time.Microsecond},
		{Path: "/mal/mirai/c.elf", Label: "malicious", Family: "mirai", Format: "elf", SizeBytes: 90000, Verdict: "malicious", Score: 10, Detectors: []string{"yara:mirai"}, Duration: 1500 * time.Microsecond},
	}

	rep := ComputeBenchmark("combined", true, "0.8.0", 2*time.Second, 48.5, samples)
	if rep.TP != 2 || rep.FN != 1 || rep.FP != 1 || rep.TN != 2 {
		t.Fatalf("unexpected confusion matrix: TP=%d FN=%d FP=%d TN=%d", rep.TP, rep.FN, rep.FP, rep.TN)
	}
	if rep.MaliciousFP != 0 || rep.SuspiciousFP != 1 || rep.NearMissCount != 1 {
		t.Fatalf("unexpected FP/near-miss breakdown: %+v", rep)
	}
	if rep.DetectorFPAttribution["tradecraft:curl-pipe"] != 1 {
		t.Fatalf("missing FP detector attribution: %+v", rep.DetectorFPAttribution)
	}
	if rep.ByFamily["mirai"].Recall != 1.0 || rep.ByFamily["lokibot"].Recall != 0.5 {
		t.Fatalf("unexpected family recall: %+v", rep.ByFamily)
	}

	// Budget checks: passes with loose budget, fails on tight FPR & recall budgets.
	if errs := CheckBenchmarkBudget(rep, BenchmarkBudget{MaxMaliciousFPR: 0, MaxSuspiciousFPR: 0.5, MinRecall: 0.5}, nil); len(errs) != 0 {
		t.Fatalf("expected budget pass, got %v", errs)
	}
	errs := CheckBenchmarkBudget(rep, BenchmarkBudget{MaxMaliciousFPR: 0, MaxSuspiciousFPR: 0.01, MinRecall: 0.90}, nil)
	if len(errs) != 2 {
		t.Fatalf("expected 2 budget failures, got %v", errs)
	}

	md := RenderBenchmarkMarkdown(rep, errs)
	if !strings.Contains(md, "[hash-blind]") || !strings.Contains(md, "Per-Family Recall") || !strings.Contains(md, "tradecraft:curl-pipe") {
		t.Fatalf("markdown missing expected sections:\n%s", md)
	}
}

func TestClassifyFormat(t *testing.T) {
	if got := ClassifyFormat("x", []byte{0x7f, 'E', 'L', 'F'}); got != "elf" {
		t.Fatalf("elf got %q", got)
	}
	if got := ClassifyFormat("x", []byte{'M', 'Z', 0x90, 0x00}); got != "pe" {
		t.Fatalf("pe got %q", got)
	}
	if got := ClassifyFormat("x.py", nil); got != "script" {
		t.Fatalf("script got %q", got)
	}
}
