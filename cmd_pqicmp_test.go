package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/s-b-repo/cau/internal/pqicmp"
	"github.com/s-b-repo/cau/internal/report"
)

func TestCmdPQICMPKeygenAndHelp(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"pq-icmp", "--help"}, &out, &errBuf); code != report.ExitOK {
		t.Fatalf("pq-icmp --help exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "ML-KEM-1024") || !strings.Contains(out.String(), "4-packet") {
		t.Fatalf("unexpected pq-icmp help output: %s", out.String())
	}

	dir := t.TempDir()
	prefix := filepath.Join(dir, "mgmt")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"pq-icmp", "keygen", "--out", prefix}, &out, &errBuf); code != report.ExitOK {
		t.Fatalf("pq-icmp keygen exit=%d stderr=%s", code, errBuf.String())
	}
	fi, err := os.Stat(prefix + ".key")
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 key mode, got %o", fi.Mode().Perm())
	}
	priv, err := pqicmp.LoadPrivateKeyFile(prefix + ".key")
	if err != nil {
		t.Fatalf("LoadPrivateKeyFile: %v", err)
	}
	pub, err := pqicmp.LoadPublicKeyFile(prefix + ".pub")
	if err != nil {
		t.Fatalf("LoadPublicKeyFile: %v", err)
	}
	sealed, err := pqicmp.Seal(pub, nil, nil, []byte("cli-keygen-ok"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	plain, err := pqicmp.Open(priv, nil, nil, sealed)
	if err != nil || string(plain) != "cli-keygen-ok" {
		t.Fatalf("Open: plain=%q err=%v", plain, err)
	}

	// Test ACL init, add-user, list, revoke, and Cloudflare Tunnel config generator.
	aclFile := filepath.Join(dir, "acl.json")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"pq-icmp", "acl", "init", "--file", aclFile, "--quorum", "2"}, &out, &errBuf); code != report.ExitOK {
		t.Fatalf("acl init exit=%d stderr=%s", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"pq-icmp", "acl", "add-user", "--file", aclFile, "--user", "alice", "--role", "admin", "--agents", "*"}, &out, &errBuf); code != report.ExitOK {
		t.Fatalf("acl add-user exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Layer 1 URI: otpauth://totp/") || !strings.Contains(out.String(), "Layer 2 URI: otpauth://totp/") {
		t.Fatalf("expected both Layer 1 and Layer 2 otpauth URIs, got: %s", out.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"pq-icmp", "acl", "list", "--file", aclFile}, &out, &errBuf); code != report.ExitOK || !strings.Contains(out.String(), "[REDACTED]") {
		t.Fatalf("acl list exit=%d out=%s stderr=%s", code, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"pq-icmp", "tunnel", "config", "--hostname", "cau.example.com", "--systemd"}, &out, &errBuf); code != report.ExitOK {
		t.Fatalf("tunnel config exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "protocol: quic") || !strings.Contains(out.String(), "cau.example.com") {
		t.Fatalf("unexpected tunnel config output: %s", out.String())
	}

	// Test automated first-time deployment CLI.
	deployDir := filepath.Join(dir, "first-deploy")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"pq-icmp", "deploy", "--dir", deployDir, "--mode", "cloudflare", "--hostname", "soc.example.com", "--admin", "alice", "--admin2", "bob", "--quorum", "2"}, &out, &errBuf); code != report.ExitOK {
		t.Fatalf("pq-icmp deploy exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "First-Time Deployment Ready") || !strings.Contains(out.String(), "cloudflared-cau.yml") {
		t.Fatalf("unexpected deploy output: %s", out.String())
	}
}
