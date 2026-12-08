//go:build android

package inventory

import (
	"context"
	"time"

	"github.com/s-b-repo/cau/internal/nativecmd"
)

const androidCmd = "/system/bin/cmd"

func platformCollections(ctx context.Context) []Collection {
	c := collection("android-package-manager", "system")
	qctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, warned, err := nativecmd.Unix(qctx, androidCmd, "package", "list", "packages", "-f", "--show-versioncode")
	if err != nil {
		// Older Android releases lack --show-versioncode; retry with -f alone.
		out, warned, err = nativecmd.Unix(qctx, androidCmd, "package", "list", "packages", "-f")
	}
	if err != nil {
		c.fail(err, "Android package manager query failed (run from adb shell or as root)")
		return []Collection{c}
	}
	c = parseAndroidPackages(c, out)
	if warned && c.Status == Complete {
		c.fail(nil, "Android package manager reported warnings")
	}
	return []Collection{c}
}
