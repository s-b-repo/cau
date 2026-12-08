package persist

import (
	"path/filepath"
	"regexp"
	"strings"
)

var (
	polkitAllowAll = regexp.MustCompile(`polkit\.Result\.YES`)
	polkitGuard    = regexp.MustCompile(`(?:action\.id|subject\.isInGroup|subject\.user|subject\.local|subject\.active)`)
	polkitSpawn    = regexp.MustCompile(`polkit\.spawn\s*\(`)
)

// checkAtJobs audits scheduled `at` spool jobs, which execute commands once at a
// future time outside cron and systemd timers.
func (a *audit) checkAtJobs() {
	for _, d := range []string{"var/spool/cron/atjobs", "var/spool/at"} {
		for _, rel := range a.list(d) {
			if filepath.Base(rel) == ".SEQ" {
				continue
			}
			a.scanExec(rel, a.read(rel), "persist.at", techAtJob, nil)
		}
	}
}

// checkNetworkManager audits NetworkManager dispatcher scripts, which run as
// root on every interface up/down or connectivity event.
func (a *audit) checkNetworkManager() {
	for _, d := range []string{
		"etc/NetworkManager/dispatcher.d",
		"etc/NetworkManager/dispatcher.d/pre-up.d",
		"etc/NetworkManager/dispatcher.d/pre-down.d",
	} {
		for _, rel := range a.list(d) {
			a.scanScript(rel, a.read(rel), "persist.nm-dispatcher", techUdev)
		}
	}
}

// checkPolkit audits local Polkit JavaScript rules under /etc/polkit-1/rules.d.
// A blanket rule returning polkit.Result.YES without scoping action or subject
// grants silent passwordless root privilege escalation, and polkit.spawn runs
// arbitrary binaries as the polkit daemon.
func (a *audit) checkPolkit() {
	for _, rel := range a.list("etc/polkit-1/rules.d") {
		lines := a.read(rel)
		if len(lines) == 0 {
			continue
		}
		joined := strings.Join(lines, "\n")
		if polkitAllowAll.MatchString(joined) && !polkitGuard.MatchString(joined) {
			a.add(Finding{
				Class: "persist.polkit.allow-all", Score: 8, Technique: techPolkit,
				Path: rel, Line: 1,
				Detail:   "a local Polkit rule returns polkit.Result.YES without scoping action.id or subject",
				Evidence: "unscoped polkit.Result.YES",
			})
		}
		a.scanExec(rel, lines, "persist.polkit", techPolkit, polkitSpawn.MatchString)
	}
}
