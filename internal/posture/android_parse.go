package posture

import "strings"

// androidPostureInput holds the raw property/sysfs observations read on Android.
type androidPostureInput struct {
	selinuxEnforce    string // "1", "0", "Enforcing", "Permissive", or ""
	verifiedBootState string // "green", "yellow", "orange", or ""
	flashLocked       string // "1", "0", or ""
	cryptoState       string // "encrypted", "unencrypted", "unsupported", or ""
	cryptoType        string // "file", "block", "none", or ""
}

func readAndroidPosture(r *Report, in androidPostureInput) {
	// Platform enforcement profiles: SELinux, Verified Boot, bootloader lock.
	var profiles []FirewallProfile
	expected := 3

	switch strings.ToLower(strings.TrimSpace(in.selinuxEnforce)) {
	case "1", "enforcing":
		profiles = append(profiles, FirewallProfile{Name: "selinux-enforcing", Enabled: true})
	case "0", "permissive", "disabled":
		profiles = append(profiles, FirewallProfile{Name: "selinux-enforcing", Enabled: false})
	}

	switch strings.ToLower(strings.TrimSpace(in.verifiedBootState)) {
	case "green":
		profiles = append(profiles, FirewallProfile{Name: "verified-boot", Enabled: true})
	case "yellow", "orange", "red":
		profiles = append(profiles, FirewallProfile{Name: "verified-boot", Enabled: false})
	}

	switch strings.TrimSpace(in.flashLocked) {
	case "1":
		profiles = append(profiles, FirewallProfile{Name: "bootloader-locked", Enabled: true})
	case "0":
		profiles = append(profiles, FirewallProfile{Name: "bootloader-locked", Enabled: false})
	}

	r.Firewall.Profiles = profiles
	switch {
	case len(profiles) == expected:
		r.Firewall.Status = observed
	case len(profiles) > 0:
		r.Firewall.Status = partial
	default:
		r.Firewall.Status = unavailable
	}

	// Disk / data partition encryption via ro.crypto.state and ro.crypto.type.
	state := strings.ToLower(strings.TrimSpace(in.cryptoState))
	ctype := strings.ToLower(strings.TrimSpace(in.cryptoType))
	switch state {
	case "encrypted":
		r.DiskEncryption.Status = observed
		r.DiskEncryption.Protection = "on"
		switch ctype {
		case "file":
			r.DiskEncryption.Volume = "file-based-encrypted"
		case "block":
			r.DiskEncryption.Volume = "full-disk-encrypted"
		default:
			r.DiskEncryption.Volume = "encrypted"
		}
	case "unencrypted", "unsupported":
		r.DiskEncryption.Status = observed
		r.DiskEncryption.Protection = "off"
		r.DiskEncryption.Volume = "decrypted"
	}
}
