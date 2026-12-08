package persist

import (
	"context"
	"sort"
	"strings"

	"github.com/s-b-repo/cau/internal/desktop"
)

// Android has no cron, systemd or rc files. What keeps malware working there
// is what the user was talked into granting: an accessibility service reads
// and drives the screen (banking trojans overlay and steal credentials, then
// approve their own permissions), and a notification listener reads every
// notification, one-time codes included. Both are ordinary features, so a
// grant is judged by where its app came from: a third-party app the user
// installed outside an app store is the pattern the trojans follow.
//
// The audit only reads. Its inputs are the Package Manager's list of
// third-party apps with their installers and the two secure settings that
// hold the grants, which `adb shell` can read. An app sandbox such as Termux
// may be refused them, and then the result is incomplete, never clean.

// Mobile ATT&CK techniques.
const (
	techAndroidInput       = "T1516" // Input Injection (accessibility abuse)
	techAndroidNotify      = "T1517" // Access Notifications
	techAndroidSideApp     = "T1476" // Deliver Malicious App via Other Means
	techAndroidDeviceAdmin = "T1626" // Abuse Elevation Control Mechanism (device admin)
	techAndroidVPN         = "T1638" // Proxy / Always-on VPN traffic interception
)

// androidStores are installers that review what they distribute. An app
// they installed is not sideloaded; anything else (the system package
// installer acting on a downloaded APK, adb, a browser, "null") is.
var androidStores = map[string]bool{
	"com.android.vending":             true, // Google Play
	"com.sec.android.app.samsungapps": true, // Galaxy Store
	"com.huawei.appmarket":            true, // AppGallery
	"com.amazon.venezia":              true, // Amazon Appstore
	"com.xiaomi.market":               true, // GetApps
	"com.xiaomi.mipicks":              true,
	"com.heytap.market":               true, // OPPO / OnePlus
	"com.oppo.market":                 true,
	"com.bbk.appstore":                true, // vivo
	"com.vivo.appstore":               true,
	"org.fdroid.fdroid":               true, // F-Droid
	"com.aurora.store":                true, // Aurora (Play front end)
}

type androidApp struct {
	name      string
	path      string
	installer string
}

func (a androidApp) sideloaded() bool { return !androidStores[a.installer] }

type androidSnapshot struct {
	apps          map[string]androidApp // third-party apps by package name
	accessibility []string              // enabled accessibility service components
	listeners     []string              // enabled notification listener components
	deviceAdmins  []string              // active device administrator components
	alwaysOnVPN   string                // package name of always-on VPN app, if set
	incomplete    []string
}

// parseAndroidPackages reads `cmd package list packages -f -i -U -3`:
//
//	package:/data/app/~~Q2Fu==/com.example-x9==/base.apk=com.example  installer=com.android.vending uid:10234
//
// The source path can itself contain '=', so the package name is what follows
// the last '=' of the first field.
func parseAndroidPackages(out string) (map[string]androidApp, bool) {
	apps := map[string]androidApp{}
	ok := true
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		first, ok2 := strings.CutPrefix(line, "package:")
		if !ok2 {
			ok = false
			continue
		}
		fields := strings.Fields(first)
		if len(fields) == 0 {
			ok = false
			continue
		}
		i := strings.LastIndexByte(fields[0], '=')
		if i <= 0 || i == len(fields[0])-1 {
			ok = false
			continue
		}
		app := androidApp{path: fields[0][:i], name: fields[0][i+1:], installer: "null"}
		for _, f := range fields[1:] {
			if v, found := strings.CutPrefix(f, "installer="); found && v != "" {
				app.installer = v
			}
		}
		apps[app.name] = app
	}
	return apps, ok
}

// parseAndroidComponents reads a colon-separated list of "package/class"
// components, as the secure settings store them. "null" and "" are empty.
func parseAndroidComponents(out string) []string {
	out = strings.TrimSpace(out)
	if out == "" || out == "null" {
		return nil
	}
	var comps []string
	for _, c := range strings.Split(out, ":") {
		if c = strings.TrimSpace(c); strings.Contains(c, "/") {
			comps = append(comps, c)
		}
	}
	return comps
}

func androidComponentPackage(c string) string {
	pkg, _, _ := strings.Cut(c, "/")
	return pkg
}

// judgeAndroid scores the grants. A grant to an app outside the third-party
// list is a system app's and not reported.
func judgeAndroid(s androidSnapshot) []Finding {
	var out []Finding
	granted := map[string]bool{}
	grant := func(comps []string, sideClass, storeClass, tech, what string, sideScore, storeScore int) {
		for _, c := range comps {
			app, thirdParty := s.apps[androidComponentPackage(c)]
			if !thirdParty {
				continue
			}
			granted[app.name] = true
			if app.sideloaded() {
				out = append(out, Finding{Class: sideClass, Score: sideScore, Technique: tech, Path: app.path,
					Detail: "an app installed outside an app store (installer " + app.installer + ") " + what, Evidence: c})
			} else {
				out = append(out, Finding{Class: storeClass, Score: storeScore, Technique: tech, Path: app.path,
					Detail: "an app from " + app.installer + " " + what + "; check you enabled it", Evidence: c})
			}
		}
	}
	grant(s.accessibility, "persist.android.accessibility-sideloaded", "persist.android.accessibility",
		techAndroidInput, "can read and control the screen through an accessibility service", 9, 4)
	grant(s.listeners, "persist.android.notification-listener-sideloaded", "persist.android.notification-listener",
		techAndroidNotify, "reads every notification, one-time codes included", 8, 3)
	grant(s.deviceAdmins, "persist.android.device-admin-sideloaded", "persist.android.device-admin",
		techAndroidDeviceAdmin, "holds Device Administrator privileges (can lock, wipe, or block uninstall)", 9, 4)
	if vpn := strings.TrimSpace(s.alwaysOnVPN); vpn != "" && vpn != "null" {
		if app, thirdParty := s.apps[vpn]; thirdParty {
			granted[app.name] = true
			if app.sideloaded() {
				out = append(out, Finding{Class: "persist.android.vpn-sideloaded", Score: 7, Technique: techAndroidVPN, Path: app.path,
					Detail: "an app installed outside an app store (installer " + app.installer + ") is configured as the always-on VPN", Evidence: vpn})
			} else {
				out = append(out, Finding{Class: "persist.android.vpn", Score: 2, Technique: techAndroidVPN, Path: app.path,
					Detail: "an app from " + app.installer + " is configured as the always-on VPN; check you enabled it", Evidence: vpn})
			}
		}
	}

	names := make([]string, 0, len(s.apps))
	for name := range s.apps {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if app := s.apps[name]; app.sideloaded() && !granted[name] {
			out = append(out, Finding{Class: "persist.android.sideloaded", Score: 2, Technique: techAndroidSideApp, Path: app.path,
				Detail: "an app installed outside an app store (installer " + app.installer + ")", Evidence: name})
		}
	}
	return out
}

func scanAndroid(opts Options, threshold int) *Result {
	parent := opts.Context
	if parent == nil {
		parent = context.Background() // audit:ok compatibility for callers without a context, bounded below
	}
	ctx, cancel := context.WithTimeout(parent, desktop.QueryTimeout())
	defer cancel()
	s := readAndroidSnapshot(ctx)
	result := &Result{Root: "host", Source: "android-package-and-settings", Threshold: threshold, Incomplete: s.incomplete}
	result.Checked = len(s.apps)
	result.Findings = judgeAndroid(s)
	sortFindings(result.Findings)
	return result
}
