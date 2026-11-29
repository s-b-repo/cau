package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestKernelCapabilityEvidenceRequiresCurrentVerifiedReport(t *testing.T) {
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	fields := map[string]any{
		"schema_version": "1", "scope": "live", "baseline_status": "verified",
		"boot_id": "boot-fixture", "observed_at": now.Add(-time.Minute),
		"coverage": "partial", "alert_count": 2,
	}
	evaluate := func() (*kernelCapabilityEvidence, string) {
		t.Helper()
		raw, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		return decodeKernelEvidence(raw, "boot-fixture", now)
	}
	evidence, reason := evaluate()
	if evidence == nil || reason != "" || evidence.AlertCount != 2 || evidence.Coverage != "partial" {
		t.Fatalf("expected current evidence: %+v, %q", evidence, reason)
	}
	for _, rejected := range []struct {
		field string
		value any
	}{
		{"baseline_status", "unsigned"},
		{"boot_id", "previous-boot"},
		{"scope", "fixture"},
		{"schema_version", "2"},
		{"observed_at", now.Add(-2 * time.Hour)},
		{"observed_at", now.Add(time.Minute)},
		{"alert_count", nil},
		{"alert_count", -1},
	} {
		t.Run(rejected.field, func(t *testing.T) {
			saved := fields[rejected.field]
			fields[rejected.field] = rejected.value
			evidence, reason := evaluate()
			fields[rejected.field] = saved
			if evidence != nil || reason == "" {
				t.Fatalf("invalid report accepted: %+v, %q", evidence, reason)
			}
		})
	}
}

// A report someone else could write must be refused before its contents are
// judged: its fields, the boot id included, are all forgeable.
func TestKernelReportMustBeProtected(t *testing.T) {
	if _, err := os.Stat("/proc/sys/kernel/random/boot_id"); err != nil {
		t.Skip("no Linux boot id")
	}
	dir := t.TempDir()
	report := filepath.Join(dir, "drift.json")
	if err := os.WriteFile(report, []byte(`{"schema_version":"1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, setup := range map[string]func(t *testing.T) string{
		"world-writable file": func(t *testing.T) string {
			if err := os.Chmod(report, 0o666); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.Chmod(report, 0o600) })
			return report
		},
		"symlink": func(t *testing.T) string {
			link := filepath.Join(dir, "link.json")
			if err := os.Symlink(report, link); err != nil {
				t.Fatal(err)
			}
			return link
		},
		"replaceable directory": func(t *testing.T) string {
			open := filepath.Join(dir, "open")
			if err := os.Mkdir(open, 0o777); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(open, 0o777); err != nil {
				t.Fatal(err)
			}
			p := filepath.Join(open, "drift.json")
			if err := os.WriteFile(p, []byte(`{}`), 0o600); err != nil {
				t.Fatal(err)
			}
			return p
		},
	} {
		t.Run(name, func(t *testing.T) {
			evidence, reason := readKernelReport(setup(t), time.Now())
			if evidence != nil || !strings.Contains(reason, "not protected") {
				t.Fatalf("unprotected report reached decoding: %+v, %q", evidence, reason)
			}
		})
	}
	if _, reason := readKernelReport(report, time.Now()); strings.Contains(reason, "not protected") {
		t.Fatalf("a private report was refused as unprotected: %q", reason)
	}
}
