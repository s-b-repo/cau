package mcp

import (
	"os"
	"path/filepath"
	"testing"
)

// S2-12: a component swapped for an out-of-root symlink after resolution
// must fail the immediate pre-read re-verification.
func TestSandboxVerifyCatchesComponentSwap(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(sub, "file.txt")
	if err := os.WriteFile(target, []byte("inside"), 0o600); err != nil {
		t.Fatal(err)
	}
	sb, _, err := NewSandbox(SandboxConfig{Roots: []string{root}})
	if err != nil {
		t.Fatal(err)
	}
	real, _, err := sb.ResolveFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if err := sb.Verify(real); err != nil {
		t.Fatalf("unchanged path must verify: %v", err)
	}

	// Swap the subdir for a symlink to a same-named file outside the root.
	outside := filepath.Join(t.TempDir(), "sub")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "file.txt"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(sub); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, sub); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := sb.Verify(real); err == nil {
		t.Fatal("component-swapped path verified: re-verification must refuse a path that now resolves outside the root")
	}
}
