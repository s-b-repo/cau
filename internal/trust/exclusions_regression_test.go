package trust

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveExclusionsBlocksRootAliasesParentTreesAndSymlinks(t *testing.T) {
	for _, bad := range []string{
		"//", "/tmp/..", "/etc", "/var", "/var/spool", "/root",
		"/etc/ssh", "/etc/ssh/sshd_config.d", "/etc/NetworkManager/dispatcher.d", "/etc/polkit-1/rules.d",
	} {
		if _, _, err := ResolveExclusions([]string{bad}); err == nil {
			t.Errorf("ResolveExclusions(%q) succeeded, want refusal", bad)
		}
	}

	if _, err := os.Stat("/etc"); err == nil {
		dir := t.TempDir()
		link := filepath.Join(dir, "alias")
		if err := os.Symlink("/etc", link); err != nil {
			t.Fatal(err)
		}
		if _, _, err := ResolveExclusions([]string{link}); err == nil {
			t.Errorf("ResolveExclusions(%q -> /etc) succeeded, want refusal", link)
		}
	}
}
