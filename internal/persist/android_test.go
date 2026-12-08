package persist

import "testing"

const androidPackageList = `package:/data/app/~~Q2Fu==/com.bank.helper-x9Yw==/base.apk=com.bank.helper  installer=com.google.android.packageinstaller uid:10231
package:/data/app/~~ab==/org.signal-1==/base.apk=org.signal  installer=com.android.vending uid:10180
package:/data/app/~~cd==/com.wallet.sms-2==/base.apk=com.wallet.sms  installer=null uid:10240
package:/data/app/~~ef==/com.example.game-3==/base.apk=com.example.game  installer=org.fdroid.fdroid uid:10250
package:/data/app/~~gh==/com.adb.tool-4==/base.apk=com.adb.tool  uid:10260
`

func TestParseAndroidPackages(t *testing.T) {
	apps, ok := parseAndroidPackages(androidPackageList)
	if !ok || len(apps) != 5 {
		t.Fatalf("parsed %d apps, ok=%v: %+v", len(apps), ok, apps)
	}
	if a := apps["com.bank.helper"]; a.path != "/data/app/~~Q2Fu==/com.bank.helper-x9Yw==/base.apk" || a.installer != "com.google.android.packageinstaller" {
		t.Errorf("an '=' in the path broke the split: %+v", a)
	}
	if !apps["com.adb.tool"].sideloaded() || apps["org.signal"].sideloaded() || apps["com.example.game"].sideloaded() {
		t.Error("installer provenance misjudged")
	}
	if _, ok := parseAndroidPackages("Error: java.lang.SecurityException\n"); ok {
		t.Error("an error message parsed as a package list")
	}
}

func TestParseAndroidComponents(t *testing.T) {
	if got := parseAndroidComponents("null\n"); got != nil {
		t.Errorf("null: %v", got)
	}
	got := parseAndroidComponents("com.bank.helper/com.bank.helper.Svc:com.google.android.marvin.talkback/.TalkBackService\n")
	if len(got) != 2 || androidComponentPackage(got[1]) != "com.google.android.marvin.talkback" {
		t.Errorf("components: %v", got)
	}
}

func TestJudgeAndroid(t *testing.T) {
	apps, _ := parseAndroidPackages(androidPackageList)
	s := androidSnapshot{
		apps: apps,
		accessibility: []string{
			"com.bank.helper/com.bank.helper.Svc",                 // sideloaded: the trojan pattern
			"org.signal/org.signal.A11y",                          // from Play: observation
			"com.google.android.marvin.talkback/.TalkBackService", // system app: not third-party
		},
		listeners: []string{"com.wallet.sms/com.wallet.sms.Listener"}, // installer null
	}
	got := map[string]Finding{}
	for _, f := range judgeAndroid(s) {
		got[f.Class+" "+f.Evidence] = f
	}
	want := map[string]int{
		"persist.android.accessibility-sideloaded com.bank.helper/com.bank.helper.Svc":            9,
		"persist.android.accessibility org.signal/org.signal.A11y":                                4,
		"persist.android.notification-listener-sideloaded com.wallet.sms/com.wallet.sms.Listener": 8,
		"persist.android.sideloaded com.adb.tool":                                                 2,
	}
	for k, score := range want {
		if f, ok := got[k]; !ok || f.Score != score {
			t.Errorf("%s: got %+v", k, f)
		}
	}
	if len(got) != len(want) {
		t.Errorf("unexpected findings: %+v", got)
	}
	for k := range got {
		if k == "persist.android.sideloaded com.bank.helper" {
			t.Error("an app already reported for its grant was reported again as merely sideloaded")
		}
	}
}

// Off Android the audit says it did not run; it never returns an empty,
// clean-looking result.
func TestScanAndroidIsIncompleteOffDevice(t *testing.T) {
	r := scanAndroid(Options{}, DefaultThreshold)
	if len(r.Incomplete) == 0 || len(r.Findings) != 0 {
		t.Fatalf("off-device Android scan looked complete: %+v", r)
	}
}

func TestJudgeAndroidDeviceAdminAndVPN(t *testing.T) {
	apps, _ := parseAndroidPackages(androidPackageList)
	s := androidSnapshot{
		apps:         apps,
		deviceAdmins: []string{"com.bank.helper/com.bank.helper.AdminReceiver"},
		alwaysOnVPN:  "com.wallet.sms",
	}
	got := map[string]Finding{}
	for _, f := range judgeAndroid(s) {
		got[f.Class+" "+f.Evidence] = f
	}
	if f, ok := got["persist.android.device-admin-sideloaded com.bank.helper/com.bank.helper.AdminReceiver"]; !ok || f.Score != 9 || f.Technique != techAndroidDeviceAdmin {
		t.Errorf("missing device-admin-sideloaded finding: %+v", got)
	}
	if f, ok := got["persist.android.vpn-sideloaded com.wallet.sms"]; !ok || f.Score != 7 || f.Technique != techAndroidVPN {
		t.Errorf("missing vpn-sideloaded finding: %+v", got)
	}
}
