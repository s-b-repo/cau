package posture

import (
	"context"
	"strings"

	"github.com/s-b-repo/cau/internal/nativecmd"
)

func read(ctx context.Context) Report {
	result := newReport("darwin", "application-firewall", "filevault", unavailable)
	firewall, warned, err := nativecmd.Unix(ctx, "/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate")
	if err == nil && !warned {
		readMacFirewall(&result.Firewall, string(firewall))
	}
	disk, warned, err := nativecmd.Unix(ctx, "/usr/bin/fdesetup", "status")
	if err == nil && !warned {
		readFileVault(&result.DiskEncryption, string(disk))
	}
	kh := &KernelHardening{Sysctls: map[string]string{}}
	if stealth, w, e := nativecmd.Unix(ctx, "/usr/libexec/ApplicationFirewall/socketfilterfw", "--getstealthmode"); e == nil && !w {
		s := strings.ToLower(strings.TrimSpace(string(stealth)))
		if strings.Contains(s, "enabled") || strings.Contains(s, "stealth mode on") {
			kh.Sysctls["macos.firewall_stealth"] = "enabled"
		} else if strings.Contains(s, "disabled") || strings.Contains(s, "stealth mode off") {
			kh.Sysctls["macos.firewall_stealth"] = "disabled"
		}
	}
	if sip, w, e := nativecmd.Unix(ctx, "/usr/bin/csrutil", "status"); e == nil && !w {
		s := strings.ToLower(strings.TrimSpace(string(sip)))
		if strings.Contains(s, "enabled") {
			kh.Sysctls["macos.sip"] = "enabled"
		} else if strings.Contains(s, "disabled") {
			kh.Sysctls["macos.sip"] = "disabled"
			kh.WeakenedSysctls = append(kh.WeakenedSysctls, "macos.sip")
		}
	}
	if gk, w, e := nativecmd.Unix(ctx, "/usr/sbin/spctl", "--status"); e == nil && !w {
		s := strings.ToLower(strings.TrimSpace(string(gk)))
		if strings.Contains(s, "assessments enabled") {
			kh.Sysctls["macos.gatekeeper"] = "enabled"
		} else if strings.Contains(s, "assessments disabled") {
			kh.Sysctls["macos.gatekeeper"] = "disabled"
			kh.WeakenedSysctls = append(kh.WeakenedSysctls, "macos.gatekeeper")
		}
	}
	const xprotectPlist = "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist"
	if xp, w, e := nativecmd.Unix(ctx, "/usr/bin/defaults", "read", xprotectPlist, "CFBundleShortVersionString"); e == nil && !w {
		if ver := strings.TrimSpace(string(xp)); ver != "" && len(ver) <= 64 {
			kh.Sysctls["macos.xprotect_version"] = ver
		}
	}
	if len(kh.Sysctls) > 0 {
		result.KernelHardening = kh
	}
	return result
}
