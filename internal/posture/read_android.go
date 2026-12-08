//go:build android

package posture

import (
	"context"
	"strings"

	"github.com/s-b-repo/cau/internal/nativecmd"
	"github.com/s-b-repo/cau/internal/safefs"
)

const (
	androidGetprop    = "/system/bin/getprop"
	androidGetenforce = "/system/bin/getenforce"
)

func read(ctx context.Context) Report {
	result := newReport("android", "android-selinux-and-verified-boot", "android-userdata-encryption", unavailable)
	var in androidPostureInput

	if data, err := safefs.ReadFile("/sys/fs/selinux/enforce", 64); err == nil {
		in.selinuxEnforce = strings.TrimSpace(string(data))
	} else if out, warned, err := nativecmd.Unix(ctx, androidGetenforce); err == nil && !warned {
		in.selinuxEnforce = strings.TrimSpace(string(out))
	}

	getprop := func(name string) string {
		out, warned, err := nativecmd.Unix(ctx, androidGetprop, name)
		if err != nil || warned {
			return ""
		}
		return strings.TrimSpace(string(out))
	}
	in.verifiedBootState = getprop("ro.boot.verifiedbootstate")
	in.flashLocked = getprop("ro.boot.flash.locked")
	in.cryptoState = getprop("ro.crypto.state")
	in.cryptoType = getprop("ro.crypto.type")

	readAndroidPosture(&result, in)
	return result
}
