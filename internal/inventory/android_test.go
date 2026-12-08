package inventory

import "testing"

func TestParseAndroidPackages(t *testing.T) {
	sample := []byte("package:/data/app/~~Q2Fu==/com.example.app-1==/base.apk=com.example.app versionCode:104\n" +
		"package:/system/priv-app/Settings/Settings.apk=com.android.settings versionCode:35\n" +
		"package:/data/app/org.fdroid.fdroid/base.apk=org.fdroid.fdroid\n")
	c := parseAndroidPackages(collection("android-package-manager", "system"), sample)
	if c.Status != Complete || len(c.Packages) != 3 {
		t.Fatalf("got status=%s len=%d reason=%q", c.Status, len(c.Packages), c.Reason)
	}
	if c.Packages[0].ID != "com.example.app" || c.Packages[0].Version != "104" {
		t.Errorf("unexpected first package: %+v", c.Packages[0])
	}
	if c.Packages[2].ID != "org.fdroid.fdroid" || c.Packages[2].Version != "unknown" {
		t.Errorf("unexpected third package: %+v", c.Packages[2])
	}

	bad := parseAndroidPackages(collection("android-package-manager", "system"), []byte("Error: SecurityException\n"))
	if bad.Status == Complete {
		t.Fatalf("error output should not be Complete: %+v", bad)
	}
}
