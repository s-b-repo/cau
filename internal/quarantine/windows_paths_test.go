package quarantine

import "testing"

func TestIsProtectedQuarantinePathForOS(t *testing.T) {
	blocked := []struct {
		goos string
		path string
	}{
		{"windows", `C:\Windows\System32\kernel32.dll`},
		{"windows", `c:/windows/explorer.exe`},
		{"windows", `\\?\C:\Program Files\CAU\cau.exe`},
		{"windows", `\\.\C:\Windows\System32\kernel32.dll`},
		{"windows", `\\?\GLOBALROOT\Device\HarddiskVolume1\Windows\System32\cmd.exe`},
		{"windows", `\\?\Volume{12345678-1234-1234-1234-1234567890ab}\Windows\System32\cmd.exe`},
		{"windows", `C:\Program Files (x86)\App\app.dll`},
		{"windows", `C:\ProgramData\CAU\quarantine\index.json`},
		{"windows", `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\x.lnk`},
		{"windows", `C:\System Volume Information\foo`},
		{"darwin", `/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder`},
		{"darwin", `/System/Volumes/Data/Library/LaunchDaemons/org.example.plist`},
		{"darwin", `/System/Volumes/Data2/private/tmp/malware`},
		{"darwin", `/Users/alice/Library/LaunchAgents/bad.plist`},
		{"darwin", `/library/application support/cau/cau.conf`},
		{"darwin", `/private/etc/hosts`},
		{"linux", `/usr/bin/sh`},
	}
	for _, tc := range blocked {
		if !isProtectedQuarantinePathForOS(tc.path, tc.goos) {
			t.Errorf("isProtectedQuarantinePathForOS(%s, %q) = false, want true", tc.goos, tc.path)
		}
	}

	allowed := []struct {
		goos string
		path string
	}{
		{"windows", `C:\Users\alice\Downloads\dropper.exe`},
		{"windows", `C:\Temp\evil.ps1`},
		{"darwin", `/System/Volumes/Data/private/tmp/malware`},
		{"darwin", `/Applications/Evil.app/Contents/MacOS/Evil`},
		{"linux", `/tmp/malware`},
	}
	for _, tc := range allowed {
		if isProtectedQuarantinePathForOS(tc.path, tc.goos) {
			t.Errorf("isProtectedQuarantinePathForOS(%s, %q) = true, want false", tc.goos, tc.path)
		}
	}
}

func TestValidateWindowsTargetPath(t *testing.T) {
	bad := []string{
		`C:\Temp\payload.exe:hidden`,
		`\\server\share\file.txt:Zone.Identifier`,
		`\\.\C:\Temp\payload.exe`,
		`\\?\GLOBALROOT\Device\HarddiskVolume1\Temp\a.exe`,
		`\\?\Volume{12345678-1234-1234-1234-1234567890ab}\a.exe`,
		`C:\Temp\CON`,
		`C:\Temp\nul.txt`,
		`C:\Temp\COM1.exe `,
		`C:\Temp\con .txt`,
		`C:\Temp\LPT9.`,
	}
	for _, p := range bad {
		if err := validateWindowsTargetPath(p, "windows"); err == nil {
			t.Errorf("validateWindowsTargetPath(%q) = nil, want error", p)
		}
	}
	good := []string{
		`C:\Users\alice\Downloads\sample.exe`,
		`\\?\C:\Very\Long\Path\console.bin`,
		`\\server\share\folder\file.txt`,
	}
	for _, p := range good {
		if err := validateWindowsTargetPath(p, "windows"); err != nil {
			t.Errorf("validateWindowsTargetPath(%q) unexpected error: %v", p, err)
		}
	}
	if err := validateWindowsTargetPath(`/tmp/foo:bar/CON`, "linux"); err != nil {
		t.Errorf("non-windows path should not fail Windows checks: %v", err)
	}
}
