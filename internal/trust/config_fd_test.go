package trust

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// S2-08: the target passes every mode/owner/type check, but LoadConfig
// opens O_NOFOLLOW first, so a symlink at the config path is still refused
// — the check can no longer be raced by swapping the path for a link to a
// passing file between stat and open.
func TestLoadConfigRefusesSymlinkToPassingTarget(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.conf")
	if err := os.WriteFile(target, []byte("respond = stop\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckFile(target); err != nil {
		t.Fatalf("fixture target must pass CheckFile: %v", err)
	}
	link := filepath.Join(dir, "cau.conf")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	cfg, err := LoadConfig(link)
	if err == nil {
		t.Fatalf("LoadConfig(symlink) = %+v, want refusal", cfg)
	}
	if !errors.Is(err, ErrUnsafePath) {
		t.Logf("refusal (open-first, not the Lstat check): %v", err)
	}
	// And the real file itself loads (the fd-based path did not break it).
	cfg, err = LoadConfig(target)
	if err != nil {
		t.Fatalf("LoadConfig(real file): %v", err)
	}
	if cfg.Respond != "stop" {
		t.Errorf("Respond = %q, want stop", cfg.Respond)
	}
}
