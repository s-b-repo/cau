package main

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/s-b-repo/cau/internal/correlate"
	"github.com/s-b-repo/cau/internal/selftest"
	"github.com/s-b-repo/cau/internal/trust"
)

func boolp(b bool) *bool { return &b }

// Precedence is built-in default, then the configuration file, then the command
// line. The last of those is the one an operator just typed, so it has to win.
func TestConfigDoesNotOverrideAnExplicitFlag(t *testing.T) {
	respond, quarantine, blockExe, netblock, reportOnly := "stop", true, true, true, false
	feed, store := "", ""
	exclude := []string{}
	cfg := trust.Config{
		Respond: "kill", Quarantine: boolp(false), BlockExe: boolp(false),
		Netblock: boolp(false), ReportOnly: boolp(true), Feed: "/from/config", QuarantineStore: store,
	}
	// The operator typed every one of them, so the file changes nothing.
	given := map[string]bool{
		"respond": true, "quarantine": true, "block-exe": true,
		"netblock": true, "report-only": true, "feed": true,
	}
	cfg.QuarantineStore = ""
	applyConfigDefaults(cfg, given, &respond, &quarantine, &blockExe, &netblock, &reportOnly, &feed, &store, &exclude, false)
	if respond != "stop" || !quarantine || !blockExe || !netblock || reportOnly || feed != "" || store != "" {
		t.Errorf("an explicit flag must win over the config file: respond=%q q=%v b=%v n=%v ro=%v feed=%q store=%q",
			respond, quarantine, blockExe, netblock, reportOnly, feed, store)
	}
}

func TestConfigFillsWhatWasNotTyped(t *testing.T) {
	respond, quarantine, blockExe, netblock, reportOnly := "stop", true, true, true, false
	feed, store := "", ""
	exclude := []string{}
	cfg := trust.Config{
		Respond: "kill", Quarantine: boolp(false), BlockExe: boolp(false),
		Netblock: boolp(false), ReportOnly: boolp(true), Feed: "/from/config", QuarantineStore: store,
	}
	applyConfigDefaults(cfg, map[string]bool{}, &respond, &quarantine, &blockExe, &netblock, &reportOnly, &feed, &store, &exclude, false)
	if respond != "kill" || quarantine || blockExe || netblock || !reportOnly || feed != "/from/config" {
		t.Errorf("the config file should fill in untyped settings, got respond=%q q=%v b=%v n=%v ro=%v feed=%q",
			respond, quarantine, blockExe, netblock, reportOnly, feed)
	}
}

// The vault location is the one setting an operator most often needs to change
// after the unit's ReadWritePaths moves: cau-defend.service runs as root, the
// vault's default is under $HOME, and ProtectSystem=strict makes /root read-only,
// so on a packaged host every quarantine used to fail and leave the vault empty.
// The file is the one place that change can be signed into the integrity baseline.
func TestConfigFillsTheVaultLocation(t *testing.T) {
	respond, quarantine, blockExe, netblock, reportOnly := "stop", true, true, true, false
	feed, store := "", ""
	exclude := []string{}
	cfg := trust.Config{
		Respond: "kill", Quarantine: boolp(false), BlockExe: boolp(false),
		Netblock: boolp(false), ReportOnly: boolp(true), Feed: "/from/config",
		QuarantineStore: "/var/lib/cau/quarantine",
	}
	applyConfigDefaults(cfg, map[string]bool{}, &respond, &quarantine, &blockExe, &netblock, &reportOnly, &feed, &store, &exclude, false)
	if store != "/var/lib/cau/quarantine" {
		t.Errorf("the config file should set the vault location, got %q", store)
	}

	// And the flag still wins, because it is the more recent statement of intent.
	store = "/from/argv"
	applyConfigDefaults(cfg, map[string]bool{"quarantine-store": true},
		&respond, &quarantine, &blockExe, &netblock, &reportOnly, &feed, &store, &exclude, false)
	if store != "/from/argv" {
		t.Errorf("an explicit --quarantine-store must win, got %q", store)
	}
}

// An absent setting in the file must leave the built-in default alone, rather
// than reading as "false".
func TestEmptyConfigKeepsDefaults(t *testing.T) {
	respond, quarantine, blockExe, netblock, reportOnly := "stop", true, true, true, false
	feed, store := "", ""
	exclude := []string{}
	applyConfigDefaults(trust.Config{}, map[string]bool{}, &respond, &quarantine, &blockExe, &netblock, &reportOnly, &feed, &store, &exclude, false)
	if respond != "stop" || !quarantine || !blockExe || !netblock || reportOnly || store != "" {
		t.Errorf("an empty config must change nothing, got respond=%q q=%v b=%v n=%v ro=%v store=%q",
			respond, quarantine, blockExe, netblock, reportOnly, store)
	}
}

func TestReportOnlyDisablesEveryAction(t *testing.T) {
	respond, quarantine, blockExe, netblock := "kill", true, true, true
	applyReportOnly(true, &respond, &quarantine, &blockExe, &netblock)
	if respond != "" || quarantine || blockExe || netblock {
		t.Errorf("--report-only must leave nothing armed: respond=%q q=%v b=%v n=%v",
			respond, quarantine, blockExe, netblock)
	}
}

func TestRespondNoneIsTheEmptyAction(t *testing.T) {
	respond, q, b, n := "none", true, true, true
	applyReportOnly(false, &respond, &q, &b, &n)
	if respond != "" {
		t.Errorf("respond=none should normalise to the empty action, got %q", respond)
	}
	// "none" only disables the process response; the rest stay as configured.
	if !q || !b || !n {
		t.Error("respond=none must not disable quarantine or the blocks")
	}
}

// ── where incidents go, and refusing to be redirected ───────────────────────

func siemFixture(t *testing.T, pin string) *fixture {
	t.Helper()
	f := newFixture(t)
	if pin == "" {
		return f
	}
	dir := t.TempDir()
	res := filepath.Join(dir, "cau.conf")
	if err := os.WriteFile(res, []byte("siem = "+pin+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m, err := selftest.Compute([]selftest.Resource{{Name: selftestResConfig, Path: res}})
	if err != nil {
		t.Fatal(err)
	}
	m.Pins = map[string]string{selftest.PinSIEM: pin}
	man := filepath.Join(dir, "integrity.json")
	if err := selftest.WriteManifest(man, m); err != nil {
		t.Fatal(err)
	}
	g, err := trust.NewGuard(man, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.d.guard = g
	return f
}

func quiet(string, ...interface{}) {}

func TestSIEMFlagWinsOverEverything(t *testing.T) {
	f := siemFixture(t, "10.0.0.5")
	t.Setenv(envSIEM, "10.0.0.9")
	got := f.d.resolveSIEM("10.0.0.7", true, trust.Config{SIEM: "10.0.0.5"}, quiet)
	if got != "10.0.0.7" {
		t.Errorf("resolveSIEM = %q, want the flag 10.0.0.7", got)
	}
}

func TestSIEMEnvBeatsConfig(t *testing.T) {
	f := newFixture(t)
	t.Setenv(envSIEM, "10.0.0.9")
	if got := f.d.resolveSIEM("", false, trust.Config{SIEM: "10.0.0.5"}, quiet); got != "10.0.0.9" {
		t.Errorf("resolveSIEM = %q, want the environment 10.0.0.9", got)
	}
}

func TestSIEMFromConfigWhenItMatchesThePin(t *testing.T) {
	f := siemFixture(t, "10.0.0.5")
	t.Setenv(envSIEM, "")
	got := f.d.resolveSIEM("", false, trust.Config{SIEM: "10.0.0.5", Path: "/etc/cau/cau.conf"}, quiet)
	if got != "10.0.0.5" {
		t.Errorf("resolveSIEM = %q, want 10.0.0.5", got)
	}
	if inc := f.d.cycle(); len(inc) != 0 {
		t.Errorf("a config that matches its pin must raise nothing, got %+v", inc)
	}
}

// The attack this pin exists for: rewrite one line of the config and the agent
// both stops telling the real SIEM and starts telling yours.
func TestTamperedSIEMIsIgnoredAndRaised(t *testing.T) {
	f := siemFixture(t, "10.0.0.5")
	t.Setenv(envSIEM, "")
	got := f.d.resolveSIEM("", false, trust.Config{SIEM: "evil.example.com", Path: "/etc/cau/cau.conf"}, quiet)
	if got != "10.0.0.5" {
		t.Errorf("resolveSIEM = %q, want the pinned 10.0.0.5, not the edited address", got)
	}
	incidents := f.d.cycle()
	if !hasClass(incidents, "defend.tamper.siem-redirected") {
		t.Fatalf("a redirected SIEM address must be raised, got %+v", incidents)
	}
	for _, inc := range incidents {
		for _, s := range inc.Signals {
			if s.Class == "defend.tamper.siem-redirected" && !inc.Confirmed {
				t.Error("a signed-baseline mismatch is a fact about the host, so it should confirm on its own")
			}
		}
	}
}

// Deleting the address is the quieter version of the same attack.
func TestRemovedSIEMFallsBackToThePinAndIsRaised(t *testing.T) {
	f := siemFixture(t, "10.0.0.5")
	t.Setenv(envSIEM, "")
	if got := f.d.resolveSIEM("", false, trust.Config{Path: "/etc/cau/cau.conf"}, quiet); got != "10.0.0.5" {
		t.Errorf("resolveSIEM = %q, want the pinned 10.0.0.5", got)
	}
	if !hasClass(f.d.cycle(), "defend.tamper.siem-removed") {
		t.Error("removing the SIEM address must be raised")
	}
}

// With no pin recorded there is nothing to compare against, so the configured
// address is simply used. An unverified host must not look like an attacked one.
func TestUnpinnedSIEMIsUsedAsConfigured(t *testing.T) {
	f := newFixture(t)
	t.Setenv(envSIEM, "")
	if got := f.d.resolveSIEM("", false, trust.Config{SIEM: "10.0.0.5"}, quiet); got != "10.0.0.5" {
		t.Errorf("resolveSIEM = %q, want 10.0.0.5", got)
	}
	if inc := f.d.cycle(); len(inc) != 0 {
		t.Errorf("no pin means nothing to report, got %+v", inc)
	}
}

// ── the threat feed, which is the cheapest thing to blind ───────────────────

// feedLayer must not install a feed that does not match the baseline, and must
// keep serving the last good one: an attacker who can corrupt the file should
// be able to freeze the intel layer, loudly, not switch it off.
func TestTamperedFeedIsRefusedAndLastGoodKept(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	feed := filepath.Join(dir, "feed.txt")
	if err := os.WriteFile(feed, []byte("1.2.3.4\n5.6.7.8\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m, err := selftest.Compute([]selftest.Resource{{Name: selftestResFeed, Path: feed}})
	if err != nil {
		t.Fatal(err)
	}
	man := filepath.Join(dir, "integrity.json")
	if err := selftest.WriteManifest(man, m); err != nil {
		t.Fatal(err)
	}
	g, err := trust.NewGuard(man, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.d.guard, f.d.feedPath = g, feed

	f.d.feedLayer()
	good := f.d.feed.Load()
	if good == nil || good.Count() != 2 {
		t.Fatalf("the baselined feed should load, got %v", good)
	}

	// Empty it, as an attacker silencing every intel verdict would.
	if err := os.WriteFile(feed, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	f.d.feedLayer()

	if now := f.d.feed.Load(); now != good {
		t.Error("a feed that fails its integrity check must not replace the last good one")
	}
	if !hasClass(f.d.cycle(), "defend.tamper.feed") {
		t.Error("a tampered feed must be raised as an incident")
	}
}

// Without a baseline the feed still has to load, or adding integrity checking
// would silently disable intel on every host that never recorded one.
func TestFeedLoadsWithNoBaseline(t *testing.T) {
	f := newFixture(t)
	feed := filepath.Join(t.TempDir(), "feed.txt")
	if err := os.WriteFile(feed, []byte("1.2.3.4\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.d.feedPath = feed
	f.d.feedLayer()
	if got := f.d.feed.Load(); got == nil || got.Count() == 0 {
		t.Error("with no baseline the feed should load as before")
	}
}

// A feed anyone can rewrite is refused on its permissions alone, before its
// contents are even considered.
func TestWorldWritableFeedIsRefused(t *testing.T) {
	f := newFixture(t)
	feed := filepath.Join(t.TempDir(), "feed.txt")
	if err := os.WriteFile(feed, []byte("1.2.3.4\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Explicitly, because the umask would turn a 0o666 create into 0664 and
	// test group- rather than world-writable.
	if err := os.Chmod(feed, 0o666); err != nil {
		t.Fatal(err)
	}
	f.d.feedPath = feed
	f.d.feedLayer()
	if f.d.feed.Load() != nil {
		t.Error("a world-writable feed must not be loaded")
	}
	if !hasClass(f.d.cycle(), "defend.tamper.feed") {
		t.Error("a world-writable feed must be raised")
	}
}

// ── a pinned key that cannot be used must not become "no key" ───────────────

// The pinned key is the only thing that resists an attacker who rewrites the
// content and rebaselines the manifest to match, and it is also what vouches
// for the pinned SIEM address. If an unreadable or malformed key quietly meant
// "digest check only", corrupting one file would downgrade the agent from the
// strong state to the weak one with every later log line still looking healthy.
func TestUnusablePinnedKeyIsAnError(t *testing.T) {
	dir := t.TempDir()

	missing := filepath.Join(dir, "absent.hex")
	if _, err := resolveSelftestPubkey(missing); err == nil {
		t.Error("an unreadable pinned key must be an error, not a silent downgrade")
	}

	garbage := filepath.Join(dir, "garbage.hex")
	if err := os.WriteFile(garbage, []byte("not hex at all"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveSelftestPubkey(garbage); err == nil {
		t.Error("a malformed pinned key must be an error")
	}

	short := filepath.Join(dir, "short.hex")
	if err := os.WriteFile(short, []byte("abcd"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveSelftestPubkey(short); err == nil {
		t.Error("a key of the wrong length must be an error")
	}
}

// The same applies to the environment, which is how the service unit supplies it.
func TestUnusablePinnedKeyFromEnvIsAnError(t *testing.T) {
	t.Setenv(envSelftestKey, "nonsense")
	if _, err := resolveSelftestPubkey(""); err == nil {
		t.Errorf("a malformed $%s must be an error", envSelftestKey)
	}
}

// Asking for no key at all is not a failure: most hosts have no baseline, and
// an unsigned digest check is a legitimate state the agent reports honestly.
func TestNoPinnedKeyIsNotAnError(t *testing.T) {
	t.Setenv(envSelftestKey, "")
	key, err := resolveSelftestPubkey("")
	if err != nil {
		t.Fatalf("no key requested must not be an error: %v", err)
	}
	if key.set {
		t.Error("no key was asked for, so none should be set")
	}
}

// hasClass reports whether any incident carries a signal of this class.
func hasClass(incidents []correlate.Incident, class string) bool {
	for _, inc := range incidents {
		for _, s := range inc.Signals {
			if strings.HasPrefix(s.Class, class) {
				return true
			}
		}
	}
	return false
}

// F2: an emptied feed must not silently replace a populated one, even with no
// baseline to catch it by digest. That is how the intel layer goes quiet.
func TestEmptiedFeedDoesNotReplaceAGoodOne(t *testing.T) {
	f := newFixture(t)
	feed := filepath.Join(t.TempDir(), "feed.txt")
	if err := os.WriteFile(feed, []byte("1.2.3.4\n5.6.7.8\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.d.feedPath = feed
	f.d.feedLayer()
	good := f.d.feed.Load()
	if good == nil || good.Count() != 2 {
		t.Fatalf("the feed should load, got %v", good)
	}
	if err := os.WriteFile(feed, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	f.d.feedLayer()
	if f.d.feed.Load() != good {
		t.Error("an empty feed must not replace a populated one")
	}
	if !hasClass(f.d.cycle(), tamperFeed) {
		t.Error("an emptied feed must be raised")
	}
}

// F4: a resource that is tampered with, fixed, then tampered with again must
// alert both times. The incident fingerprint is identical every time, so
// without state tracking everything after the first raise is swallowed.
func TestRepeatTamperAlertsAgainAfterRecovery(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	feed := filepath.Join(dir, "feed.txt")
	original := []byte("1.2.3.4\n5.6.7.8\n")
	if err := os.WriteFile(feed, original, 0o644); err != nil {
		t.Fatal(err)
	}
	m, err := selftest.Compute([]selftest.Resource{{Name: selftestResFeed, Path: feed}})
	if err != nil {
		t.Fatal(err)
	}
	man := filepath.Join(dir, "integrity.json")
	if err := selftest.WriteManifest(man, m); err != nil {
		t.Fatal(err)
	}
	g, err := trust.NewGuard(man, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.d.guard, f.d.feedPath = g, feed

	f.d.feedLayer()
	f.d.cycle() // clean

	// First tamper.
	if err := os.WriteFile(feed, []byte("9.9.9.9\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.d.feedLayer()
	if !hasClass(f.d.cycle(), tamperFeed) {
		t.Fatal("the first tamper must be raised")
	}

	// Put it back as the baseline describes it: the state is clean again.
	if err := os.WriteFile(feed, original, 0o644); err != nil {
		t.Fatal(err)
	}
	f.d.feedLayer()
	f.d.cycle()

	// Tamper again. This is the raise that used to be swallowed for the rest of
	// the daemon's life.
	if err := os.WriteFile(feed, []byte("8.8.8.8\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.d.feedLayer()
	if !hasClass(f.d.cycle(), tamperFeed) {
		t.Error("a second tamper after recovery must be raised again, not suppressed")
	}
}

// F3's other half: re-recording the baseline has to take effect without a
// restart, or an operator who updates the feed and re-records is still told
// their feed is tampered with until they bounce the service.
func TestRebaselinedFeedIsAcceptedWithoutRestart(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	feed := filepath.Join(dir, "feed.txt")
	if err := os.WriteFile(feed, []byte("1.2.3.4\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	record := func() {
		m, err := selftest.Compute([]selftest.Resource{{Name: selftestResFeed, Path: feed}})
		if err != nil {
			t.Fatal(err)
		}
		if err := selftest.WriteManifest(filepath.Join(dir, "integrity.json"), m); err != nil {
			t.Fatal(err)
		}
	}
	record()
	g, err := trust.NewGuard(filepath.Join(dir, "integrity.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	f.d.guard, f.d.feedPath = g, feed
	f.d.feedLayer()
	if got := f.d.feed.Load(); got == nil || got.Count() != 1 {
		t.Fatalf("the baselined feed should load, got %v", got)
	}

	// A legitimate update: more indicators, and the baseline re-recorded, with
	// no restart in between.
	if err := os.WriteFile(feed, []byte("1.2.3.4\n5.6.7.8\n7.7.7.7\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	record()
	f.d.feedLayer()
	if got := f.d.feed.Load(); got == nil || got.Count() != 3 {
		t.Fatalf("a re-recorded feed must be accepted without a restart, got %v", got)
	}
	if hasClass(f.d.cycle(), tamperFeed) {
		t.Error("a legitimate re-recorded update must not be reported as tampering")
	}
}

// ── weaknesses: guarantees that are not actually in force ───────────────────

// Overriding the pinned SIEM address from the environment is the one way left
// to redirect the stream without the config digest changing. The override is
// honoured, because it is operator intent, but it must never be silent.
func TestOverridingThePinnedSIEMIsReported(t *testing.T) {
	f := siemFixture(t, "10.0.0.5")
	t.Setenv(envSIEM, "attacker.example.com")
	got := f.d.resolveSIEM("", false, trust.Config{SIEM: "10.0.0.5", Path: "/etc/cau/cau.conf"}, quiet)
	if got != "attacker.example.com" {
		t.Errorf("resolveSIEM = %q; an explicit override should still win", got)
	}
	incidents := f.d.cycle()
	if !hasClass(incidents, weakSIEMOverridden) {
		t.Fatalf("setting the pin aside must be reported, got %+v", incidents)
	}
	// It is a misconfiguration, not an attack: it must not confirm, because a
	// confirmed incident is one the daemon would act on.
	for _, inc := range incidents {
		for _, s := range inc.Signals {
			if s.Class == weakSIEMOverridden {
				if inc.Confirmed {
					t.Error("a weakness must not confirm on its own")
				}
				if s.Live {
					t.Error("a weakness is not live state")
				}
			}
		}
	}
}

// An override that matches the pin is not a weakness at all.
func TestOverrideMatchingThePinIsQuiet(t *testing.T) {
	f := siemFixture(t, "10.0.0.5")
	t.Setenv(envSIEM, "10.0.0.5")
	if got := f.d.resolveSIEM("", false, trust.Config{SIEM: "10.0.0.5"}, quiet); got != "10.0.0.5" {
		t.Errorf("resolveSIEM = %q", got)
	}
	if hasClass(f.d.cycle(), weakSIEMOverridden) {
		t.Error("an override equal to the pin is not a weakness")
	}
}

// With no pin recorded there is nothing being set aside, so an override is
// simply configuration.
func TestOverrideWithoutAPinIsQuiet(t *testing.T) {
	f := newFixture(t)
	t.Setenv(envSIEM, "10.0.0.9")
	if got := f.d.resolveSIEM("", false, trust.Config{}, quiet); got != "10.0.0.9" {
		t.Errorf("resolveSIEM = %q", got)
	}
	if hasClass(f.d.cycle(), weakSIEMOverridden) {
		t.Error("no pin means no weakness to report")
	}
}

// A weakness is reported once per state, like a tamper, so a long-running
// daemon does not repeat it every cycle.
func TestWeaknessIsReportedOncePerState(t *testing.T) {
	f := newFixture(t)
	f.d.weakness(weakSIEMInsecureTLS, "https://a", "first")
	if !hasClass(f.d.cycle(), weakSIEMInsecureTLS) {
		t.Fatal("the first report must be raised")
	}
	f.d.weakness(weakSIEMInsecureTLS, "https://a", "same state")
	if hasClass(f.d.cycle(), weakSIEMInsecureTLS) {
		t.Error("an unchanged weakness must not be repeated")
	}
	f.d.weakness(weakSIEMInsecureTLS, "https://b", "changed")
	if !hasClass(f.d.cycle(), weakSIEMInsecureTLS) {
		t.Error("a changed weakness must be raised again")
	}
}

// ── the certificate pin: who may answer at the pinned address ───────────────

// certPinFixture baselines a config carrying a cert pin, and signs the pin
// value into the manifest the way `cau selftest --record` does.
func certPinFixture(t *testing.T, pin string) *fixture {
	t.Helper()
	f := newFixture(t)
	dir := t.TempDir()
	conf := filepath.Join(dir, "cau.conf")
	if err := os.WriteFile(conf, []byte("siem = 10.0.0.5\nsiem-cert-pin = "+pin+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m, err := selftest.Compute([]selftest.Resource{{Name: selftestResConfig, Path: conf}})
	if err != nil {
		t.Fatal(err)
	}
	m.Pins = map[string]string{selftest.PinSIEM: "10.0.0.5", selftest.PinSIEMCert: pin}
	man := filepath.Join(dir, "integrity.json")
	if err := selftest.WriteManifest(man, m); err != nil {
		t.Fatal(err)
	}
	g, err := trust.NewGuard(man, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.d.guard = g
	return f
}

func TestCertPinFromConfigIsUsedWhenItMatchesThePin(t *testing.T) {
	const pin = "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	f := certPinFixture(t, pin)
	got := f.d.resolveCertPins(trust.Config{SIEMCertPins: []string{pin}, Path: "/etc/cau/cau.conf"}, quiet)
	if len(got) != 1 || got[0] != pin {
		t.Errorf("resolveCertPins = %v, want [%s]", got, pin)
	}
	if inc := f.d.cycle(); len(inc) != 0 {
		t.Errorf("a matching pin must raise nothing, got %+v", inc)
	}
}

// Swapping the pin for your own collector's is the other half of the redirect
// the address pin closes, so the signed value has to win.
func TestSwappedCertPinUsesTheBaselinedOne(t *testing.T) {
	const good = "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	const evil = "sha256/BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
	f := certPinFixture(t, good)
	got := f.d.resolveCertPins(trust.Config{SIEMCertPins: []string{evil}, Path: "/etc/cau/cau.conf"}, quiet)
	if len(got) != 1 || got[0] != good {
		t.Errorf("resolveCertPins = %v, want the baselined [%s]", got, good)
	}
	if !hasClass(f.d.cycle(), "defend.tamper.siem-cert-pin-changed") {
		t.Error("a changed certificate pin must be raised")
	}
}

// Deleting the pin is the quieter version: it would let any certificate the
// host trusts receive the incidents again.
func TestRemovedCertPinUsesTheBaselinedOne(t *testing.T) {
	const good = "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	f := certPinFixture(t, good)
	got := f.d.resolveCertPins(trust.Config{Path: "/etc/cau/cau.conf"}, quiet)
	if len(got) != 1 || got[0] != good {
		t.Errorf("resolveCertPins = %v, want the baselined [%s]", got, good)
	}
	if !hasClass(f.d.cycle(), "defend.tamper.siem-cert-pin-removed") {
		t.Error("a removed certificate pin must be raised")
	}
}

// With nothing pinned in the baseline the configured value is simply used: an
// unverified host must not look like an attacked one.
func TestCertPinWithoutABaselineIsUsedAsConfigured(t *testing.T) {
	f := newFixture(t)
	const pin = "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	got := f.d.resolveCertPins(trust.Config{SIEMCertPins: []string{pin}}, quiet)
	if len(got) != 1 || got[0] != pin {
		t.Errorf("resolveCertPins = %v, want [%s]", got, pin)
	}
	if inc := f.d.cycle(); len(inc) != 0 {
		t.Errorf("no baseline means nothing to report, got %+v", inc)
	}
}

// The shipped configuration file documents its keys commented out, so a normal
// read of it says nothing about whether the parser understands them. Every key
// the file documents is uncommented here and the result parsed: a key that lands
// in Unknown is a line promising a setting that silently does nothing, which is
// the failure this file already had once for the vault location. Trusting that
// whoever edits packaging/cau.conf also re-runs the daemon is not a gate.
func TestShippedConfigIsFullyUnderstood(t *testing.T) {
	src, err := os.ReadFile("packaging/cau.conf")
	if err != nil {
		t.Fatalf("read packaging/cau.conf: %v", err)
	}
	// A documented key is a commented assignment. Prose comments do not match,
	// so only settings are uncommented.
	var lines []string
	for _, line := range strings.Split(string(src), "\n") {
		if trimmed := strings.TrimLeft(line, " \t"); strings.HasPrefix(trimmed, "#") {
			candidate := strings.TrimLeft(strings.TrimPrefix(trimmed, "#"), " \t")
			if configKeyLine.MatchString(candidate) {
				line = strings.Repeat(" ", len(line)-len(trimmed)) + candidate
			}
		}
		lines = append(lines, line)
	}
	// A documented key is written in the shipped file as a placeholder — the
	// vault and the exclusion both have to say *something* — and a placeholder
	// path cannot exist, so validation of it would be testing the documentation
	// rather than the parser. Swap the placeholders for directories that do.
	body := strings.Join(lines, "\n")
	lab := t.TempDir()
	body = strings.ReplaceAll(body, "/path/to/malware-lab", lab)
	dir := t.TempDir()
	uncommented := filepath.Join(dir, "cau.conf")
	if err := os.WriteFile(uncommented, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := trust.LoadConfig(uncommented)
	if err != nil {
		t.Fatalf("LoadConfig with every documented key active: %v", err)
	}
	if len(cfg.Unknown) != 0 {
		t.Errorf("packaging/cau.conf documents %d key(s) the parser does not know: %v",
			len(cfg.Unknown), cfg.Unknown)
	}
	// The vault key is the reason this test exists, so pin it to the file rather
	// than rely on the comment above it surviving the next edit.
	if cfg.QuarantineStore == "" {
		t.Error("packaging/cau.conf should document quarantine-store, and it should parse")
	}
	if len(cfg.ExcludePaths) != 1 || cfg.ExcludePaths[0] != lab {
		t.Errorf("packaging/cau.conf should document exclude and it should parse, got %v for %q", cfg.ExcludePaths, lab)
	}
}

// configKeyLine matches an uncommented setting line: a key of lowercase words and
// hyphens, an equals sign, and a value.
var configKeyLine = regexp.MustCompile(`^[a-z][a-z0-9-]*[[:space:]]*=`)

// An exclusion is the one setting that can make the agent blind, so the parser
// gates it rather than accepting whatever was typed. The set the persistence
// audit reads is exempt from being exempt: an EDR that can be told to stop
// watching what runs at boot is an EDR with an off switch.
func TestExclusionsAreRefusedWhenTheyWouldBlindTheAgent(t *testing.T) {
	for _, tc := range []struct{ name, body, want string }{
		{"relative", "exclude = corpus/.\n", "not an absolute path"},
		{"root", "exclude = /\n", "exclude everything"},
		{"boot tree", "exclude = /etc/systemd\n", "cannot be exempted"},
		{"child of a boot tree", "exclude = /etc/cron.d\n", "cannot be exempted"},
		{"a file", "exclude = /etc/hostname\n", "not a directory"},
	} {
		if _, err := trust.LoadConfig(writeTrustConf(t, tc.body)); err == nil {
			t.Errorf("%s: %q should be refused", tc.name, tc.body)
		} else if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: want %q, got %q", tc.name, tc.want, err.Error())
		}
	}
}

// A stale exclusion â a tmpfs tree that came and went, a directory not created
// yet â used to take the whole list down with it: one such line once cost an
// operator's entire tooling tree its exclusion, and the vault filled with the
// repo's own detection fixtures because the daemon fell back to acting
// defaults. The entry is dropped and named now, and the tree it names is
// scanned, which is the fail direction the setting was written for.
func TestAStaleExclusionIsDroppedAndNamedNotRefused(t *testing.T) {
	lab := t.TempDir()
	cfg, err := trust.LoadConfig(writeTrustConf(t, "exclude = "+lab+"\nexclude = /nope/not/here\n"))
	if err != nil {
		t.Fatalf("a stale entry refused the whole list: %v", err)
	}
	if len(cfg.ExcludePaths) != 1 || cfg.ExcludePaths[0] != filepath.Clean(lab) {
		t.Errorf("ExcludePaths = %v, want the one real directory", cfg.ExcludePaths)
	}
	if len(cfg.ExcludeWarnings) != 1 || !strings.Contains(cfg.ExcludeWarnings[0], "/nope/not/here") {
		t.Errorf("ExcludeWarnings = %v, want the stale path named", cfg.ExcludeWarnings)
	}
	// The refused list still refuses: the tolerance is for absence, nothing else.
	if _, err := trust.LoadConfig(writeTrustConf(t, "exclude = "+lab+"\nexclude = /etc/systemd\n")); err == nil {
		t.Error("a boot-tree entry beside a valid one must still refuse the list")
	}
}

// An existing directory is applied with no warning, and the stale rule does not
// become an exemption an attacker can use.
func TestAnExistingDirectoryIsStillExcluded(t *testing.T) {
	lab := t.TempDir()
	cfg, err := trust.LoadConfig(writeTrustConf(t, "exclude = "+lab+"\n"))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if len(cfg.ExcludePaths) != 1 || cfg.ExcludePaths[0] != filepath.Clean(lab) || len(cfg.ExcludeWarnings) != 0 {
		t.Errorf("ExcludePaths = %v warnings = %v, want one path and no warnings", cfg.ExcludePaths, cfg.ExcludeWarnings)
	}
}

// A real directory is accepted, and more than one may carry one line.
func TestExclusionsAcceptExistingDirectories(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	cfg, err := trust.LoadConfig(writeTrustConf(t, "exclude = "+a+"\nexclude = "+b+"\n"))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if len(cfg.ExcludePaths) != 2 {
		t.Fatalf("ExcludePaths = %v, want both", cfg.ExcludePaths)
	}
	if err := trust.ValidateExclusions(cfg.ExcludePaths); err != nil {
		t.Errorf("ValidateExclusions rejected a valid list: %v", err)
	}
}

func writeTrustConf(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "cau.conf")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// An exclusion only counts if it is applied where a path is decided, not just
// recorded: this is the case that quarantined 17 files from a malware-analysis
// repo, including its deliberately malicious test corpus, because nothing told
// the file layer to leave that tree alone.
func TestDefenderDoesNotEnqueueAnExcludedTree(t *testing.T) {
	d := &defender{roots: []string{"/tmp"}}
	d.ready()
	excluded := filepath.Join(t.TempDir(), "corpus")
	scanned := filepath.Join(t.TempDir(), "work")

	d.exclude = []string{excluded}
	if !d.excluded(filepath.Join(excluded, "smoke", "malicious", "mimikatz_strings.bin")) {
		t.Error("a file inside the excluded tree should be excluded")
	}
	if d.excluded(filepath.Join(scanned, "innocent.bin")) {
		t.Error("a file outside the excluded tree should still be scanned")
	}
	// Cleaned forms must not smuggle a path past the check.
	if !d.excluded(filepath.Join(excluded, ".", "..", filepath.Base(excluded), "x.bin")) {
		t.Error("an un-cleaned path into the excluded tree should still be excluded")
	}

	// And the watch root itself goes, rather than being announced to the kernel
	// only for every event from it to be discarded.
	d.roots = []string{excluded, scanned}
	if got := removeRoot(d.roots, excluded); len(got) != 1 || got[0] != scanned {
		t.Errorf("removeRoot = %v, want just the surviving root", got)
	}
}

// The pinned public key belongs on the host — the agent reads it every cycle —
// and a public key forges nothing. The key-on-host warning is about a private
// key left beside its baseline, so the pinned key's own path is dropped rather
// than warned about, or every signed install cries wolf and the warning stops
// meaning anything.
func TestWithoutPathDropsThePinnedKey(t *testing.T) {
	keys := []string{"/etc/cau/selftest.pub", "/etc/cau/priv.hex", "/var/lib/cau/old.key"}
	got := withoutPath(keys, "/etc/cau/selftest.pub")
	if len(got) != 2 || got[0] != "/etc/cau/priv.hex" || got[1] != "/var/lib/cau/old.key" {
		t.Errorf("withoutPath = %v, want the private keys it found, minus the pinned public key", got)
	}
	// No pinned path (a key from the environment or the build) drops nothing,
	// and dropping a path that is not in the list changes nothing either.
	if got := withoutPath(keys, ""); len(got) != 3 {
		t.Errorf("an empty drop must keep every key: %v", got)
	}
	if got := withoutPath(keys, "/not/here.hex"); len(got) != 3 {
		t.Errorf("dropping an absent path must keep every key: %v", got)
	}
	if got := withoutPath(nil, "/etc/cau/selftest.pub"); got != nil {
		t.Errorf("an empty list stays empty: %v", got)
	}
}

// An exclusion is the one setting that can make the agent blind, so a hostile
// one has to end up with the agent scanning MORE, not less. cmdDefend answers an
// unusable config by running on built-in defaults and raising tamper: the
// exclusion is refused, nothing is excluded, and the incident says why.
func TestAHostileExclusionLeavesNothingExcluded(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "cau.conf")
	if err := os.WriteFile(conf, []byte("exclude = /\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var o, e bytes.Buffer
	// --once --no-watch keeps the daemon from starting, so this is a usage-level
	// assertion about what the config turned into rather than about a run.
	code := cmdDefend([]string{"--config", conf, "--once", "--no-watch"}, &o, &e)
	if code == 4 {
		t.Fatalf("an unusable config is tamper, not a usage error: %q", e.String())
	}
	// The status line carries the whole reason; the report truncates its detail,
	// so neither stream alone is the whole answer.
	seen := o.String() + "\n" + e.String()
	if want := "would exclude everything"; !strings.Contains(seen, want) {
		t.Errorf("want the refusal reason %q, got:\nstderr: %s\nstdout: %s", want, firstLines(e.String(), 4), firstLines(o.String(), 8))
	}
	if want := "defend.tamper.config-unusable"; !strings.Contains(seen, want) {
		t.Error("an unusable exclusion should be raised as a tamper incident, not quietly ignored")
	}
}

// S2-10: a cau.conf that drifted from its signed baseline must not move
// the response posture. The configured report-only=true is frozen at the
// default, and the drift is raised as a tamper incident (here via the same
// startFault->tamper path cmdDefend uses). First-run/no-baseline applies.
func TestConfigDriftFreezesResponseKeys(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "cau.conf")
	good := "report-only = false\nrespond = stop\n"
	if err := os.WriteFile(conf, []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := selftest.Compute([]selftest.Resource{{Name: selftestResConfig, Path: conf}})
	if err != nil {
		t.Fatal(err)
	}
	man := filepath.Join(dir, "integrity.json")
	if err := selftest.WriteManifest(man, m); err != nil {
		t.Fatal(err)
	}
	// The attacker edits the baselined file: report-only on, respond kill.
	if err := os.WriteFile(conf, []byte("report-only = true\nrespond = kill\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := trust.LoadConfig(conf)
	if err != nil {
		t.Fatal(err)
	}
	drifted, reason := configDrifted(cfg, man, nil, nil)
	if !drifted {
		t.Fatalf("configDrifted = false (%q), want true for a drifted cau.conf", reason)
	}
	respond, quarantine, blockExe, netblock, reportOnly := "stop", true, true, true, false
	feed, store := "", ""
	exclude := []string{}
	applyConfigDefaults(cfg, map[string]bool{}, &respond, &quarantine, &blockExe, &netblock, &reportOnly, &feed, &store, &exclude, drifted)
	if respond != "stop" || reportOnly {
		t.Errorf("drifted config applied: respond=%q reportOnly=%v, want the frozen defaults (stop/false)", respond, reportOnly)
	}
	// The incident path cmdDefend takes for this fault.
	f := newFixture(t)
	f.d.tamper(tamperConfig, reason, "drift detail: "+reason)
	if !hasClass(f.d.cycle(), tamperConfig) {
		t.Error("a drifted configuration must raise the tamper incident")
	}
	// No baseline at all: apply as today (first run).
	if drifted, _ := configDrifted(cfg, filepath.Join(dir, "missing.json"), nil, nil); drifted {
		t.Error("no-baseline host reported drifted; first run must apply the file")
	}
	// Restoring the baselined bytes clears the drift.
	if err := os.WriteFile(conf, []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg2, err := trust.LoadConfig(conf)
	if err != nil {
		t.Fatal(err)
	}
	if drifted, reason := configDrifted(cfg2, man, nil, nil); drifted {
		t.Errorf("restored config reported drifted (%q)", reason)
	}
}

func firstLines(s string, n int) string {
	all := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(all) > n {
		all = all[:n]
	}
	return strings.Join(all, "\n")
}
