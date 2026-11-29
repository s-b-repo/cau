//go:build android

package persist

import (
	"context"

	"github.com/s-b-repo/cau/internal/nativecmd"
)

// /system/bin/cmd is called directly: pm and settings are shell wrappers
// that find cmd through PATH, which nativecmd fixes to a Linux search path.
const androidCmd = "/system/bin/cmd"

func readAndroidSnapshot(ctx context.Context) androidSnapshot {
	var s androidSnapshot
	out, warned, err := nativecmd.Unix(ctx, androidCmd, "package", "list", "packages", "-f", "-i", "-U", "-3")
	apps, parsed := parseAndroidPackages(string(out))
	switch {
	case err != nil || warned:
		// Without the app list no grant can be judged, so nothing is.
		s.incomplete = append(s.incomplete, "third-party package list (run from adb shell or as root)")
		return s
	case !parsed:
		s.incomplete = append(s.incomplete, "third-party package list had unrecognised lines")
	}
	s.apps = apps
	for _, setting := range []struct {
		key  string
		into *[]string
	}{
		{"enabled_accessibility_services", &s.accessibility},
		{"enabled_notification_listeners", &s.listeners},
	} {
		out, warned, err := nativecmd.Unix(ctx, androidCmd, "settings", "get", "secure", setting.key)
		if err != nil || warned {
			s.incomplete = append(s.incomplete, "secure setting "+setting.key)
			continue
		}
		*setting.into = parseAndroidComponents(string(out))
	}
	return s
}
