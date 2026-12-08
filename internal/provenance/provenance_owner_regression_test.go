package provenance

import (
	"os"
	"path/filepath"
	"testing"
)

// Regression test for Part 1 provenance memory/CPU optimization:
//   - Manager() probes DB directories without triggering full Load().
//   - NewOwnerOnly(root) resolves package ownership without reading *.md5sums.
//   - Lookup remains accurate after internal build maps are freed post-load.
func TestOwnerOnlyAndManagerLazyProbeRegression(t *testing.T) {
	root := t.TempDir()
	infoDir := filepath.Join(root, "var", "lib", "dpkg", "info")
	if err := os.MkdirAll(infoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "var", "lib", "dpkg", "status"), []byte(
		"Package: demo-pkg\nStatus: install ok installed\nVersion: 1.2.3\n\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(infoDir, "demo-pkg.list"), []byte("/usr/bin/demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Put an unreadable/invalid md5sums file to prove NewOwnerOnly never reads it.
	if err := os.WriteFile(filepath.Join(infoDir, "demo-pkg.md5sums"), []byte("00000000000000000000000000000000  usr/bin/demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	r := NewOwnerOnly(root)
	if mgr := r.Manager(); mgr != "dpkg" {
		t.Fatalf("Manager() = %q, want dpkg", mgr)
	}
	// Manager() must not have loaded the database yet.
	if r.loaded {
		t.Fatal("Manager() must probe without triggering full database load")
	}

	p := r.Lookup("/usr/bin/demo", Digests{MD5: "ffffffffffffffffffffffffffffffff"})
	if p.Package != "demo-pkg" || p.Version != "1.2.3" {
		t.Fatalf("OwnerOnly Lookup = %+v, want demo-pkg 1.2.3", p)
	}
	// In owner-only mode, md5sums were skipped so no mismatch finding is synthesized.
	if p.Finding != nil {
		t.Fatalf("OwnerOnly should skip md5sums verification, got finding: %+v", p.Finding)
	}
	// Build-only scratch maps should be freed after load.
	if r.pkgIndex != nil || r.divert != nil || r.scratch != nil {
		t.Errorf("build-only maps were not freed after load: pkgIndex=%v divert=%v scratch=%v",
			r.pkgIndex != nil, r.divert != nil, r.scratch != nil)
	}
}
