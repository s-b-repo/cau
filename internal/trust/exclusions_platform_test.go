package trust

import "testing"

func TestCheckProtectedExclusionCrossPlatform(t *testing.T) {
	blocked := []struct {
		goos string
		path string
	}{
		{"windows", `C:\`},
		{"windows", `c:/`},
		{"windows", `\\?\C:\`},
		{"windows", `\\.\C:\Temp`},
		{"windows", `\\?\GLOBALROOT\Device\HarddiskVolume1\Temp`},
		{"windows", `\\?\Volume{12345678-1234-1234-1234-1234567890ab}\Temp`},
		{"windows", `\\server\share\`},
		{"windows", `C:\Windows\System32`},
		{"windows", `c:\program files\cau`},
		{"windows", `C:\Program Files (x86)\Foo`},
		{"windows", `C:\ProgramData\CAU`},
		{"windows", `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup`},
		{"windows", `C:\ProgramData\Microsoft`},
		{"darwin", `/System/Volumes/Data/Library/LaunchDaemons`},
		{"darwin", `/library/launchagents/foo.plist`},
		{"darwin", `/Library/Application Support/CAU`},
		{"darwin", `/private/etc/paths.d`},
		{"darwin", `/System/Volumes/Data`},
		{"linux", `/`},
		{"linux", `/etc/systemd/system`},
	}
	for _, tc := range blocked {
		if err := checkProtectedExclusion(tc.path, tc.path, tc.goos, "/"); err == nil {
			t.Errorf("checkProtectedExclusion(%s, %q) = nil, want refusal", tc.goos, tc.path)
		}
	}

	allowed := []struct {
		goos string
		path string
	}{
		{"windows", `C:\Build\Cache`},
		{"windows", `\\server\share\builds`},
		{"darwin", `/System/Volumes/Data/Users/alice/src`},
		{"darwin", `/System/Volumes/Data2/etc/foo`},
		{"linux", `/data/corpus`},
	}
	for _, tc := range allowed {
		if err := checkProtectedExclusion(tc.path, tc.path, tc.goos, "/"); err != nil {
			t.Errorf("checkProtectedExclusion(%s, %q) unexpected error: %v", tc.goos, tc.path, err)
		}
	}
}
