package correlate

import "testing"

func TestWindowsLinkableAndQuarantinableProgramData(t *testing.T) {
	linkable := []string{
		`C:\ProgramData\Updater\dropper.exe`,
		`c:/programdata/evil.ps1`,
		`C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\run.lnk`,
		`C:\Users\alice\Downloads\payload.exe`,
		`\\?\C:\ProgramData\cache\x.bin`,
	}
	for _, p := range linkable {
		if !windowsLinkable(p) {
			t.Errorf("windowsLinkable(%q) = false, want true", p)
		}
	}

	unlinked := []string{
		`C:\Windows\System32\cmd.exe`,
		`C:\Program Files\CAU\cau.exe`,
		`C:\Program Files (x86)\App\app.exe`,
		`C:\ProgramData\CAU\quarantine\index.json`,
		`C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe`,
		`C:\ProgramData\Microsoft\Windows\WER\ReportArchive\x`,
		`C:\ProgramData\Package Cache\{GUID}\setup.exe`,
		`\\.\C:\ProgramData\evil.exe`,
		`\\?\GLOBALROOT\Device\HarddiskVolume1\ProgramData\evil.exe`,
		`\\?\Volume{12345678-1234-1234-1234-1234567890ab}\ProgramData\evil.exe`,
		`C:\ProgramData\evil.exe:ads`,
	}
	for _, p := range unlinked {
		if windowsLinkable(p) {
			t.Errorf("windowsLinkable(%q) = true, want false", p)
		}
	}

	if windowsQuarantinable(`C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\run.lnk`) {
		t.Error("shared Startup folder item must stay an alert (non-quarantinable)")
	}
	if !windowsQuarantinable(`C:\ProgramData\Updater\dropper.exe`) {
		t.Error("arbitrary ProgramData dropper should be quarantinable")
	}
	if windowsQuarantinable(`C:\ProgramData\evil\..\Microsoft\Windows Defender\x.exe`) {
		t.Error("cleaned traversal into Defender dir must not be quarantinable")
	}
}
