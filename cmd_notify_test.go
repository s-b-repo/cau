package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/s-b-repo/cau/internal/correlate"
	"github.com/s-b-repo/cau/internal/dbusnotify"
	"github.com/s-b-repo/cau/internal/report"
)

func TestNotifyTextIsInert(t *testing.T) {
	// U+202E turns "invoice<RLO>fdp.exe" into what reads as "invoiceexe.pdf".
	spoof := "invoice\u202efdp.exe"
	if got := notifyText(spoof, 100, false); got != "invoice[U+202E]fdp.exe" {
		t.Errorf("bidi override not made visible: %q", got)
	}
	if got := notifyText("a\x1b[31mb\nc\u200bd", 100, false); got != "a [31mb c[U+200B]d" {
		t.Errorf("control and zero-width characters: %q", got)
	}
	link := `<a href="https://evil.example">update</a> & <img src="x">`
	if got := notifyText(link, 200, true); strings.ContainsAny(got, "<>\"") || !strings.Contains(got, "&lt;a href=&quot;") {
		t.Errorf("markup not escaped for a markup server: %q", got)
	}
	if got := notifyText(link, 200, false); got != link {
		t.Errorf("plain-text server got escaped text it would show literally: %q", got)
	}
	if got := notifyText(strings.Repeat("x", 50), 10, false); got != strings.Repeat("x", 10)+"…" {
		t.Errorf("not truncated: %q", got)
	}
	if got := notifyText("bad\xffutf8", 20, false); !strings.HasPrefix(got, "bad") || strings.Contains(got, "\xff") {
		t.Errorf("invalid UTF-8 passed through: %q", got)
	}
}

func TestIncidentNotification(t *testing.T) {
	confirmed := &correlate.Incident{ID: "i1", Score: 19, Confirmed: true, Why: "hash match <script>",
		Files: []string{"/tmp/a", "/tmp/b", "/tmp/c"}, PIDs: []int{1, 2, 3, 4, 5}, Peers: []string{"203.0.113.9:443"}}
	n := incidentNotification(confirmed, []string{"quarantined /tmp/a", "killed 1"}, true)
	if n.Urgency != dbusnotify.UrgencyCritical || n.Timeout != 0 || n.Icon != "security-low" {
		t.Errorf("confirmed threat not critical and persistent: %+v", n)
	}
	if n.Summary != "CAU stopped a confirmed threat (score 19)" {
		t.Errorf("summary %q", n.Summary)
	}
	for _, want := range []string{"hash match &lt;script&gt;", "File: /tmp/a", "File: /tmp/b", "… and 1 more", "Process: 1, 2, 3, 4, …", "Peer: 203.0.113.9:443", "Response: quarantined /tmp/a; killed 1"} {
		if !strings.Contains(n.Body, want) {
			t.Errorf("body lacks %q:\n%s", want, n.Body)
		}
	}
	s := incidentNotification(&correlate.Incident{ID: "i2", Score: 9}, nil, false)
	if s.Urgency != dbusnotify.UrgencyNormal || s.Timeout != -1 || s.Summary != "CAU: suspicious activity (score 9)" {
		t.Errorf("suspicious incident: %+v", s)
	}
}

func incidentJSON(id string, score int, confirmed bool) string {
	return fmt.Sprintf(`{"time":"2026-11-29T00:00:00Z","incident":{"id":%q,"layers":["file"],"score":%d,"confirmed":%t,"why":"w","signals":[]}}`+"\n",
		id, score, confirmed)
}

func appendTo(t *testing.T, path, s string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
}

func TestFollowerTailsRotationAndTruncation(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "defend.jsonl")
	appendTo(t, log, "old-1\nold-2\n")
	var got []string
	collect := func(b []byte) { got = append(got, string(b)) }
	f := &follower{path: log}

	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(f.poll(collect))
	if len(got) != 0 {
		t.Fatalf("history was shown without --from-start: %v", got)
	}
	appendTo(t, log, "new-1\npart")
	must(f.poll(collect))
	appendTo(t, log, "ial\n")
	must(f.poll(collect))
	if strings.Join(got, ",") != "new-1,partial" {
		t.Fatalf("appended lines: %v", got)
	}

	// Rotation: a last line lands in the old file after the rename, then a
	// new file appears at the path.
	got = nil
	must(os.Rename(log, log+".1"))
	appendTo(t, log+".1", "late-old\n")
	appendTo(t, log, "rotated-1\n")
	must(f.poll(collect)) // drains the old file, notices the rotation
	must(f.poll(collect)) // reads the new file from its start
	if strings.Join(got, ",") != "late-old,rotated-1" {
		t.Fatalf("across rotation: %v", got)
	}

	// Truncation in place restarts from the beginning.
	got = nil
	must(os.Truncate(log, 0))
	must(f.poll(collect))
	appendTo(t, log, "after-truncate\n")
	must(f.poll(collect))
	if strings.Join(got, ",") != "after-truncate" {
		t.Fatalf("after truncation: %v", got)
	}

	// A line past the limit is dropped whole; the next one still arrives.
	got = nil
	appendTo(t, log, strings.Repeat("x", notifyMaxLine+10)+"\nnext\n")
	must(f.poll(collect))
	if strings.Join(got, ",") != "next" {
		t.Fatalf("oversized line handling: %d lines, last %q", len(got), got[len(got)-1])
	}
}

type fakeDesktop struct {
	shown []dbusnotify.Notification
	fail  bool
}

func (d *fakeDesktop) send(n dbusnotify.Notification) (uint32, error) {
	if d.fail {
		return 0, errors.New("bus gone")
	}
	d.shown = append(d.shown, n)
	return uint32(len(d.shown)), nil
}

func newTestNotifier(d *fakeDesktop, clock *time.Time) *notifier {
	return &notifier{log: "/var/log/cau/defend.jsonl", perMinute: 3, now: func() time.Time { return *clock },
		seen: map[string]seenIncident{}, send: d.send, warn: func(string, ...any) {}}
}

func TestNotifierDedupesAndEscalates(t *testing.T) {
	clock := time.Unix(1_800_000_000, 0)
	d := &fakeDesktop{}
	n := newTestNotifier(d, &clock)
	n.line([]byte(incidentJSON("a", 9, false)))
	n.line([]byte(incidentJSON("a", 10, false))) // same incident, barely changed
	n.line([]byte(incidentJSON("a", 10, true)))  // now confirmed
	n.line([]byte(incidentJSON("a", 16, true)))  // score rose by notifyRescore or more
	n.line([]byte(`{"not":"an incident"}`))
	n.line([]byte(`garbage`))
	if len(d.shown) != 3 {
		t.Fatalf("got %d notifications, want 3: %+v", len(d.shown), d.shown)
	}
	if d.shown[1].Urgency != dbusnotify.UrgencyCritical {
		t.Error("confirmation did not raise the urgency")
	}
}

func TestNotifierRateLimitsIntoOneSummary(t *testing.T) {
	clock := time.Unix(1_800_000_000, 0)
	d := &fakeDesktop{}
	n := newTestNotifier(d, &clock)
	for i := range 10 {
		n.line([]byte(incidentJSON(string(rune('a'+i)), 9, false)))
	}
	if len(d.shown) != 3 || n.suppressed != 7 {
		t.Fatalf("shown %d, suppressed %d", len(d.shown), n.suppressed)
	}
	n.flush()
	if len(d.shown) != 4 || !strings.Contains(d.shown[3].Body, "7 more incidents") {
		t.Fatalf("no summary: %+v", d.shown)
	}
	n.line([]byte(incidentJSON("z", 9, false)))
	n.flush() // within notifySummaryGap: counted, not re-shown
	if len(d.shown) != 4 || n.suppressed != 1 {
		t.Fatalf("summary refreshed too soon: shown %d suppressed %d", len(d.shown), n.suppressed)
	}
	clock = clock.Add(notifySummaryGap)
	n.flush()
	if len(d.shown) != 5 || d.shown[4].Replaces != 4 {
		t.Fatalf("summary did not update in place: %+v", d.shown[len(d.shown)-1])
	}
	clock = clock.Add(time.Minute)
	n.line([]byte(incidentJSON("fresh", 9, false)))
	if len(d.shown) != 6 {
		t.Fatal("the window did not reopen after a minute")
	}
}

func TestNotifierRetriesWhenTheBusReturns(t *testing.T) {
	clock := time.Unix(1_800_000_000, 0)
	d := &fakeDesktop{fail: true}
	n := newTestNotifier(d, &clock)
	n.line([]byte(incidentJSON("a", 12, true)))
	if len(n.pending) != 1 {
		t.Fatalf("undelivered notification not kept: %d", len(n.pending))
	}
	d.fail = false
	n.flush()
	if len(d.shown) != 1 || len(n.pending) != 0 {
		t.Fatalf("not retried: shown %d pending %d", len(d.shown), len(n.pending))
	}
}

func TestNotifyCLIOnceDryRun(t *testing.T) {
	log := filepath.Join(t.TempDir(), "defend.jsonl")
	appendTo(t, log, incidentJSON("x1", 19, true)+incidentJSON("x2", 3, false))
	code, out, errb := runCLI(t, "notify", "--once", "--dry-run", "--min-score", "5", "--log", log)
	if code != report.ExitOK {
		t.Fatalf("exit %d, stderr %s", code, errb)
	}
	if !strings.Contains(out, "[critical] CAU: confirmed threat (score 19)") || strings.Contains(out, "score 3") {
		t.Fatalf("dry run output:\n%s", out)
	}
	if code, _, _ := runCLI(t, "notify", "--max-per-minute", "0"); code != report.ExitUsage {
		t.Errorf("bad flag value exit %d", code)
	}
	if code, _, _ := runCLI(t, "notify", "--once", "--dry-run", "--log", filepath.Join(t.TempDir(), "missing")); code != report.ExitScanFailed {
		t.Errorf("missing log exit %d", code)
	}
}

func TestDefaultIncidentLogPerOS(t *testing.T) {
	if got := defaultIncidentLogForOS("linux"); got != "/var/log/cau/defend.jsonl" {
		t.Errorf("linux default log = %q", got)
	}
	if got := defaultIncidentLogForOS("darwin"); got != "/var/log/cau/incidents.jsonl" {
		t.Errorf("darwin default log = %q", got)
	}
	if got := defaultIncidentLogForOS("android"); got != "/data/local/tmp/cau/incidents.jsonl" {
		t.Errorf("android default log = %q", got)
	}
	if got := defaultIncidentLogForOS("windows"); !strings.HasSuffix(got, `CAU\Logs\incidents.jsonl`) {
		t.Errorf("windows default log = %q", got)
	}
}
