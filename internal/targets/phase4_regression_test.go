package targets

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIsVerifiedVMDiskBlobRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	realFile := filepath.Join(dir, "disk.qcow2")
	buf := make([]byte, 64)
	copy(buf, []byte{'Q', 'F', 'I', 0xfb})
	if err := os.WriteFile(realFile, buf, 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.qcow2")
	if err := os.Symlink(realFile, link); err != nil {
		t.Fatal(err)
	}
	if !IsVerifiedVMDiskBlob(realFile, VMDiskSkipThreshold+1) {
		t.Fatal("expected regular qcow2 file to be verified as VM disk blob")
	}
	if IsVerifiedVMDiskBlob(link, VMDiskSkipThreshold+1) {
		t.Fatal("symlink must never be skipped as a verified VM disk blob")
	}
}

func TestAuditExternalDesktopLureIgnoresOtherSections(t *testing.T) {
	dir := t.TempDir()
	desktop := filepath.Join(dir, "app.desktop")
	body := "[Desktop Entry]\nType=Application\nName=Safe\n[Desktop Action Extra]\nExec=/bin/sh -c evil\n"
	if err := os.WriteFile(desktop, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := auditExternalDesktopLure(dir, desktop); ok {
		t.Fatal("Exec= inside [Desktop Action Extra] was misread as [Desktop Entry] Exec=")
	}
}
