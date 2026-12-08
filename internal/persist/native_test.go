package persist

import (
	"runtime"
	"testing"
)

func TestDesktopLaunchJobArguments(t *testing.T) {
	row, err := parseLaunchJob([]byte(`{"Program":"/private/tmp/a helper","ProgramArguments":["helper","--status"]}`))
	if err != nil || row.Executable != "/private/tmp/a helper" || row.Command != "/private/tmp/a helper helper --status" {
		t.Fatalf("failed to preserve the configured path: %+v, %v", row, err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	row.Path = "/Library/LaunchAgents/org.cau.test.plist"
	finding, observed := startupFinding(row)
	if !observed || finding.Class != "persist.native.temporary-executable" || finding.Score >= DefaultThreshold ||
		finding.Executable != "/private/tmp/a helper" {
		t.Fatalf("incorrect launch job observation: %+v", finding)
	}
}

func TestDesktopLaunchJobDyldInsert(t *testing.T) {
	row, err := parseLaunchJob([]byte(`{"Program":"/usr/bin/true","EnvironmentVariables":{"DYLD_INSERT_LIBRARIES":"/tmp/evil.dylib"}}`))
	if err != nil || row.DyldInsert != "/tmp/evil.dylib" {
		t.Fatalf("failed to parse DYLD_INSERT_LIBRARIES: %+v, %v", row, err)
	}
	row.Path = "/Library/LaunchAgents/org.example.inject.plist"
	finding, observed := startupFinding(row)
	if !observed || finding.Class != "persist.native.dyld-insert" || finding.Technique != "T1574.006" || finding.Score < DefaultThreshold {
		t.Fatalf("expected dyld-insert finding: %+v", finding)
	}
}

func TestWindowsStagingPathDetected(t *testing.T) {
	row := nativeStartup{
		Path:       "LocalMachine/Registry64/Run/Updater",
		Technique:  "T1547.001",
		Executable: `C:\Users\Public\updater.exe`,
		Command:    `"C:\Users\Public\updater.exe" --silent`,
	}
	finding, observed := startupFinding(row)
	if !observed || finding.Class != "persist.native.temporary-executable" {
		t.Fatalf("expected Windows staging executable finding: %+v", finding)
	}
}
