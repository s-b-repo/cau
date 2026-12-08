package quarantine

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveQuarantinePathRefusesSystemTreeSymlink(t *testing.T) {
	target := "/usr/bin/sh"
	if _, err := os.Stat(target); err != nil {
		target = "/bin/sh"
		if _, err := os.Stat(target); err != nil {
			t.Skip("no /usr/bin/sh or /bin/sh")
		}
	}
	link := filepath.Join(t.TempDir(), "payload")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveQuarantinePath(link); err == nil {
		t.Fatalf("resolveQuarantinePath(%q -> %q) succeeded, want refusal", link, target)
	}
}
