package posture

import "testing"

func TestAndroidPosture(t *testing.T) {
	result := newReport("android", "android-selinux-and-verified-boot", "android-userdata-encryption", unavailable)
	readAndroidPosture(&result, androidPostureInput{
		selinuxEnforce:    "1",
		verifiedBootState: "green",
		flashLocked:       "1",
		cryptoState:       "encrypted",
		cryptoType:        "file",
	})
	if !result.Complete() || len(result.Firewall.Profiles) != 3 {
		t.Fatalf("expected complete Android posture: %+v", result)
	}
	for _, p := range result.Firewall.Profiles {
		if !p.Enabled {
			t.Errorf("expected profile %s enabled", p.Name)
		}
	}
	if result.DiskEncryption.Protection != "on" || result.DiskEncryption.Volume != "file-based-encrypted" {
		t.Errorf("unexpected disk encryption: %+v", result.DiskEncryption)
	}

	// Unlocked bootloader + permissive SELinux + unencrypted device.
	weak := newReport("android", "android-selinux-and-verified-boot", "android-userdata-encryption", unavailable)
	readAndroidPosture(&weak, androidPostureInput{
		selinuxEnforce:    "Permissive",
		verifiedBootState: "orange",
		flashLocked:       "0",
		cryptoState:       "unencrypted",
	})
	if !weak.Complete() || weak.DiskEncryption.Protection != "off" || weak.Firewall.Profiles[0].Enabled || weak.Firewall.Profiles[1].Enabled || weak.Firewall.Profiles[2].Enabled {
		t.Fatalf("expected weak Android posture observed accurately: %+v", weak)
	}

	// Partial observation (only SELinux readable, crypto unreadable).
	part := newReport("android", "android-selinux-and-verified-boot", "android-userdata-encryption", unavailable)
	readAndroidPosture(&part, androidPostureInput{selinuxEnforce: "1"})
	if part.Complete() || part.Firewall.Status != partial || part.DiskEncryption.Status != unavailable {
		t.Fatalf("expected partial Android posture: %+v", part)
	}
}
