//go:build android

package patches

import (
	"context"
	"strings"
	"time"

	"github.com/s-b-repo/cau/internal/nativecmd"
)

const androidGetprop = "/system/bin/getprop"

func collectAndroid(ctx context.Context, result *Assessment) {
	qctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	getprop := func(name string) string {
		out, warned, err := nativecmd.Unix(qctx, androidGetprop, name)
		if err != nil || warned {
			return ""
		}
		return strings.TrimSpace(string(out))
	}
	props := androidPatchProps{
		release:       getprop("ro.build.version.release"),
		buildID:       getprop("ro.build.display.id"),
		securityPatch: getprop("ro.build.version.security_patch"),
	}
	readAndroidPatch(result, props, time.Now())
}
