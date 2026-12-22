package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/s-b-repo/cau/internal/report"
)

func TestDiagRedactsSecretsAndWritesTarGZ(t *testing.T) {
	dir := t.TempDir()
	const (
		secretEnv = "SUPER_SECRET_ENV_VALUE_98765"
		secretTok = "tok_live_SECRET_BEARER_12345"
		secretPW  = "S3cr3tPass!"
		secretPEM = "-----BEGIN EC PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49\n-----END EC PRIVATE KEY-----"
		secretJWT = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.sigpart12345"
		secretOAC = "oauth_secret_code_555"
		secretSig = "deadbeef_sig_999"
	)
	t.Setenv("CAU_MCP_TOKEN", secretEnv)

	cfgPath := filepath.Join(dir, "cau.conf")
	cfgBody := "report-only = true\nsiem = https://user:" + secretPW + "@siem.example:55000/api?token=" + secretTok + "\n"
	if err := os.WriteFile(cfgPath, []byte(cfgBody), 0o600); err != nil {
		t.Fatal(err)
	}

	logPath := filepath.Join(dir, "defend.jsonl")
	logBody := "ORPHANED_KEY_BODY\n-----END RSA PRIVATE KEY-----\n" +
		`{"msg":"Authorization: Bearer ` + secretTok + ` password=` + secretPW + ` sig=` + secretSig + ` callback?code=` + secretOAC + ` jwt=` + secretJWT + `"}` + "\n" + secretPEM + "\n"
	if err := os.WriteFile(logPath, []byte(logBody), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errb bytes.Buffer
	rc := cmdDiag([]string{"--format", "json", "--config", cfgPath, "--log", logPath, "--tail", "10"}, &out, &errb)
	if rc != report.ExitOK {
		t.Fatalf("cmdDiag json rc=%d stderr=%s", rc, errb.String())
	}
	got := out.String()
	for _, leak := range []string{secretEnv, secretTok, secretPW, "MIGHAgEAMBMGByqGSM49", "ORPHANED_KEY_BODY", secretJWT, secretOAC, secretSig} {
		if strings.Contains(got, leak) {
			t.Fatalf("diag JSON leaked secret %q:\n%s", leak, got)
		}
	}
	if !strings.Contains(got, `"CAU_MCP_TOKEN": "set"`) {
		t.Fatalf("expected CAU_MCP_TOKEN presence marker, got:\n%s", got)
	}

	// tar.gz output writes diag.json and log-tail.txt atomically without secrets.
	bundle := filepath.Join(dir, "diag.tar.gz")
	errb.Reset()
	rc = cmdDiag([]string{"--format", "tar.gz", "--output", bundle, "--config", cfgPath, "--log", logPath}, &out, &errb)
	if rc != report.ExitOK {
		t.Fatalf("cmdDiag tar.gz rc=%d stderr=%s", rc, errb.String())
	}
	raw, err := os.ReadFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	gzr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	defer gzr.Close()
	tr := tar.NewReader(gzr)
	seen := map[string]bool{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		seen[hdr.Name] = true
		b, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		for _, leak := range []string{secretEnv, secretTok, secretPW, "MIGHAgEAMBMGByqGSM49", "ORPHANED_KEY_BODY", secretJWT, secretOAC, secretSig} {
			if strings.Contains(string(b), leak) {
				t.Fatalf("tar member %s leaked secret %q", hdr.Name, leak)
			}
		}
	}
	if !seen["diag.json"] || !seen["log-tail.txt"] {
		t.Fatalf("expected diag.json and log-tail.txt in bundle, got %v", seen)
	}

	// tar.gz without --output must fail with ExitUsage.
	if rc := cmdDiag([]string{"--format", "tar.gz"}, &out, &errb); rc != report.ExitUsage {
		t.Fatalf("expected ExitUsage without --output, got %d", rc)
	}

	// Symlinked log file must be refused by OpenNoFollow without leaking target contents.
	target := filepath.Join(dir, "secret-target.txt")
	if err := os.WriteFile(target, []byte("SYMLINK_TARGET_LEAK_MARKER\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	symLog := filepath.Join(dir, "link.jsonl")
	if err := os.Symlink(target, symLog); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errb.Reset()
	if rc := cmdDiag([]string{"--format", "json", "--config", cfgPath, "--log", symLog}, &out, &errb); rc != report.ExitOK {
		t.Fatalf("cmdDiag symlink log rc=%d stderr=%s", rc, errb.String())
	}
	if strings.Contains(out.String(), "SYMLINK_TARGET_LEAK_MARKER") {
		t.Fatalf("diag followed symlinked log file:\n%s", out.String())
	}
}
