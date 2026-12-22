package procscan

import (
	"os"
	"testing"
)

func TestDesktopAncestorsRequireCompleteChain(t *testing.T) {
	complete := map[int]int{301: 100, 100: 4}
	ancestors, known := desktopAncestors(complete, nil, 301)
	if !known || !ancestors[301] || !ancestors[100] {
		t.Fatalf("expected both ancestors: %v, complete %v", ancestors, known)
	}
	for _, parents := range []map[int]int{
		{301: 100},
		{301: 100, 100: 301},
	} {
		if _, known := desktopAncestors(parents, nil, 301); known {
			t.Fatalf("accepted an incomplete or cyclic ancestry: %v", parents)
		}
	}
}

// A Windows service's chain ends at wininit, whose parent has exited. What
// is visible is still protected; the chain just is not complete.
func TestDesktopAncestorsProtectVisiblePartOfBrokenChain(t *testing.T) {
	parents := map[int]int{900: 700, 700: 600, 600: 500} // cau -> services -> wininit -> (exited)
	protected, complete := desktopAncestors(parents, nil, 900)
	if complete || !protected[900] || !protected[700] || !protected[600] {
		t.Fatalf("visible ancestors not protected: %v complete=%v", protected, complete)
	}
}

// Malware that takes over a dead ancestor's PID is newer than the child it
// claims to be the parent of, and must not inherit the ancestor's protection.
func TestDesktopAncestorsRejectReusedParentPID(t *testing.T) {
	parents := map[int]int{900: 700, 700: 600, 600: 500, 500: 4}
	created := map[int]uint64{900: 300, 700: 200, 600: 100, 500: 999}
	protected, complete := desktopAncestors(parents, created, 900)
	if complete || protected[500] {
		t.Fatalf("a reused PID was treated as an ancestor: %v complete=%v", protected, complete)
	}
	if !protected[600] {
		t.Fatal("the real ancestor below the reuse lost protection")
	}
}

func finding(class string, score int) Finding { return Finding{Class: class, Score: score} }

func TestEvidenceKindsCountsIndependentSources(t *testing.T) {
	cases := []struct {
		name     string
		findings []Finding
		want     int
	}{
		{"one command line", []Finding{finding("procscan.cmdline.reverse-shell", 9), finding("procscan.cmdline.download-exec", 0)}, 1},
		{"command line and intel", []Finding{finding("procscan.cmdline.reverse-shell", 9), finding("procscan.intel.ip", 8)}, 2},
		{"masquerade and staging", []Finding{finding("procscan.masquerade.name-location", 9), finding(classStagingImage, 3)}, 2},
		{"context only", []Finding{finding("procscan.cmdline.reverse-shell", 0)}, 0},
	}
	for _, c := range cases {
		if got := evidenceKinds(Process{Findings: c.findings}); got != c.want {
			t.Errorf("%s: %d kinds, want %d", c.name, got, c.want)
		}
	}
}

func TestRespondDesktopKillPolicy(t *testing.T) {
	self := os.Getpid()
	broken := map[int]int{self: 700, 700: 600} // the responder's chain ends at an exited parent
	shell := Process{PID: 5000, Comm: "powershell.exe", Score: 9,
		Findings: []Finding{finding("procscan.cmdline.reverse-shell", 9)}}
	corroborated := Process{PID: 5001, Comm: "powershell.exe", Score: 17,
		Findings: []Finding{finding("procscan.cmdline.reverse-shell", 9), finding("procscan.intel.ip", 8)}}
	ancestor := Process{PID: 700, Comm: "services.exe", Score: 17,
		Findings: []Finding{finding("procscan.masquerade.name-location", 9), finding("procscan.intel.ip", 8)}}
	res := &Result{Source: "windows-cim-process", nativeParents: broken, Flagged: []Process{shell, corroborated, ancestor}}

	out := respondDesktop(res, RespondOptions{Action: ActionKill})
	reasons := map[int]string{}
	for _, r := range out {
		reasons[r.PID] = r.Reason
		if r.Applied {
			t.Fatalf("terminateDesktop is a stub on this platform, so nothing can be applied: %+v", r)
		}
	}
	if reasons[5000] != "responder ancestry is not fully visible, so a kill needs two independent kinds of malicious evidence" {
		t.Errorf("single-evidence process: %q", reasons[5000])
	}
	// The corroborated process passes the policy and reaches the terminator,
	// whose stub refuses on this platform.
	if reasons[5001] == reasons[5000] || reasons[5001] == "" {
		t.Errorf("two kinds of evidence did not pass the policy: %q", reasons[5001])
	}
	if reasons[700] != "process is the responder or one of its visible ancestors" {
		t.Errorf("visible ancestor not protected: %q", reasons[700])
	}

	// With the whole chain visible, one conclusive finding is enough, as before.
	res.nativeParents = map[int]int{self: 4}
	for _, r := range respondDesktop(res, RespondOptions{Action: ActionKill}) {
		if r.PID == 5000 && r.Reason == reasons[5000] {
			t.Errorf("complete ancestry still demanded two kinds of evidence")
		}
	}
}

func TestDesktopImageFindings(t *testing.T) {
	const root = `C:\Windows`
	classes := func(source, image string) map[string]bool {
		out := map[string]bool{}
		for _, f := range desktopImageFindings(source, image, root) {
			out[f.Class] = true
		}
		return out
	}
	win := "windows-cim-process"
	cases := []struct {
		source, image string
		want          []string
	}{
		{win, `C:\Windows\System32\svchost.exe`, nil},
		{win, `C:\Windows\SysWOW64\rundll32.exe`, nil},
		{win, `C:\Windows\explorer.exe`, nil},
		{win, `C:\Users\Public\svchost.exe`, []string{"procscan.masquerade.name-location", classStagingImage}},
		{win, `C:\Program Files\Vendor\lsass.exe`, []string{"procscan.masquerade.name-location"}},
		{win, `C:\Windows\System32\drivers\svchost.exe`, []string{"procscan.masquerade.name-location"}},
		{win, `C:\Users\bob\AppData\Roaming\scvhost.exe`, []string{"procscan.masquerade.lookalike-name"}},
		{win, `C:\Users\bob\AppData\Local\Temp\update.exe`, []string{classStagingImage}},
		{win, `C:\Windows\Tasks\x.exe`, []string{classStagingImage}},
		{win, `C:\Program Files\Mozilla Firefox\firefox.exe`, nil},
		{win, `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe`, nil},
		{"macos-ps", "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder", nil},
		{"macos-ps", "/Users/bob/Library/launchd", []string{"procscan.masquerade.name-location"}},
		{"macos-ps", "/tmp/.x/payload", []string{classStagingImage}},
		{"macos-ps", "/private/var/folders/ab/T/AppTranslocation/1/d/App.app/Contents/MacOS/App", nil},
		{"macos-ps", "/System/Volumes/Data/private/tmp/payload", []string{classStagingImage}},
		{"macos-ps", "/System/Volumes/Data/Users/Shared/drop", []string{classStagingImage}},
		{"macos-ps", "/opt/homebrew/bin/python3", nil},
	}
	for _, c := range cases {
		got := classes(c.source, c.image)
		if len(got) != len(c.want) {
			t.Errorf("%s: got %v, want %v", c.image, got, c.want)
			continue
		}
		for _, w := range c.want {
			if !got[w] {
				t.Errorf("%s: missing %s (got %v)", c.image, w, got)
			}
		}
	}
}

func TestProtectedImages(t *testing.T) {
	for rel, protected := range map[string]bool{
		`System32\svchost.exe`:                             true,
		`System32\lsass.exe`:                               true,
		`System32\WindowsPowerShell\v1.0\powershell.exe`:   false,
		`System32\cmd.exe`:                                 false,
		`SysWOW64\mshta.exe`:                               false,
		`Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe`: false,
		`Temp\svchost.exe`:                                 false,
		`System32\spool\drivers\color\x.exe`:               false,
		`explorer.exe`:                                     true,
	} {
		if got := windowsProtectedImage(rel); got != protected {
			t.Errorf("windows %s: protected=%v, want %v", rel, got, protected)
		}
	}
	for p, protected := range map[string]bool{
		"/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow": true,
		"/system/library/coreservices/loginwindow.app/Contents/MacOS/loginwindow": true,
		"/System/Volumes/Data/private/tmp/evil":                                   false,
		"/System/Volumes/Data/Applications/App.app/x":                             false,
		"/System/Volumes/Data/Users/bob/Downloads/evil":                           false,
		"/System/Volumes/Data/Library/Apple/System/Library/x":                     true,
		"/usr/libexec/trustd":                                                     true,
		"/usr/sbin/sshd":          true,
		"/bin/bash":               false,
		"/usr/bin/python3":        false,
		"/opt/homebrew/bin/socat": false,
		"/usr/local/bin/nc":       false,
		"/Applications/App.app/x": false,
		"/usr/libexecutable/evil": false,
	} {
		if got := macProtectedImage(p); got != protected {
			t.Errorf("macos %s: protected=%v, want %v", p, got, protected)
		}
	}
}

func TestAndroidVisibilityNote(t *testing.T) {
	if androidVisibility("android", "/proc", 10234) == "" {
		t.Error("an app-sandbox scan on Android was not marked partial")
	}
	for _, c := range []struct {
		goos, root string
		uid        int
	}{{"android", "/proc", 0}, {"android", "/proc", 2000}, {"linux", "/proc", 1000}, {"android", "/fixture", 10234}} {
		if note := androidVisibility(c.goos, c.root, c.uid); note != "" {
			t.Errorf("%+v: unexpected note %q", c, note)
		}
	}
}

func TestEditDistanceOne(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"scvhost.exe", "svchost.exe", true},
		{"svhost.exe", "svchost.exe", true},
		{"svchosts.exe", "svchost.exe", true},
		{"svch0st.exe", "svchost.exe", true},
		{"svchost.exe", "svchost.exe", false},
		{"iexplore.exe", "explorer.exe", false},
		{"notepad.exe", "svchost.exe", false},
	} {
		if got := editDistanceOne(c.a, c.b); got != c.want {
			t.Errorf("editDistanceOne(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

// Windows names carry .exe and any case; a reverse shell in PowerShell must be
// recognised as running in an interpreter there too.
func TestInterpreterNamesAcrossPlatforms(t *testing.T) {
	for _, comm := range []string{"bash", "python3.11", "pwsh", "powershell.exe", "PowerShell.EXE", "cmd.exe", "python.exe", "wscript.exe", "mshta.exe"} {
		if !isInterpreter(comm) {
			t.Errorf("%s not recognised as an interpreter", comm)
		}
	}
	for _, comm := range []string{"notepad.exe", "firefox", "svchost.exe", "exe", ".exe"} {
		if isInterpreter(comm) {
			t.Errorf("%s wrongly recognised as an interpreter", comm)
		}
	}
	if !isRelayTool("ncat.exe") || !isRelayTool("nc") || isRelayTool("chrome.exe") {
		t.Error("relay tool names are not matched across platforms")
	}
}
