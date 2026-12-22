package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/s-b-repo/cau/internal/correlate"
	"github.com/s-b-repo/cau/internal/dbusnotify"
	"github.com/s-b-repo/cau/internal/report"
	"github.com/s-b-repo/cau/internal/safefs"
)

const defaultIncidentLog = "/var/log/cau/defend.jsonl"

func defaultIncidentLogForOS(goos string) string {
	switch goos {
	case "windows":
		if pf := os.Getenv("ProgramFiles"); pf != "" {
			return pf + `\CAU\Logs\incidents.jsonl`
		}
		return `C:\Program Files\CAU\Logs\incidents.jsonl`
	case "darwin":
		return "/var/log/cau/incidents.jsonl"
	case "android":
		return "/data/local/tmp/cau/incidents.jsonl"
	default:
		return defaultIncidentLog
	}
}

const (
	notifyMaxLine    = 1 << 20 // an incident line longer than this is not one cau defend writes
	notifySeenCap    = 4096
	notifyPendingCap = 32
	notifyRescore    = 5 // a known incident is shown again when its score rises this much
	notifySummaryGap = 10 * time.Second
)

func cmdNotify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("notify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, `Usage: cau notify [flags]

Show cau defend incidents as native OS notifications: freedesktop D-Bus on
Linux (KDE Plasma, GNOME), Windows Toast notifications on Windows, Notification
Center on macOS, and cmd notification / Termux:API on Android. Run it in the
user session: it reads the incident log and changes nothing. Alert text is
shown as text: markup is escaped and the invisible characters used to disguise
file names are made visible.

Flags:
  --log <path>           incident log to follow (default `+defaultIncidentLogForOS(runtime.GOOS)+`)
  --from-start           also show incidents already in the log
  --min-score <n>        ignore incidents scoring below n (default 0)
  --max-per-minute <n>   notifications per minute before the rest are counted
                         into one summary (default 6)
  --once                 show what the log holds now and exit
  --dry-run              print the notifications instead of sending them

On Linux, reading the default log needs membership of the cau-alerts group,
which `+"`make install-kde`"+` sets up. On macOS, /var/log/cau/incidents.jsonl
is root-only (0700/0600) by default; run `+"`cau notify`"+` in the logged-in
desktop session against a readable copy or operator-granted --log path
(osascript notifications must run inside the GUI user session, not as root).
Exit codes: 0 stopped cleanly, 2 the
log or notification service could not be used, 3 output error, 4 usage.
`)
	}
	logPath := fs.String("log", defaultIncidentLogForOS(runtime.GOOS), "incident log to follow")
	fromStart := fs.Bool("from-start", false, "also show incidents already in the log")
	minScore := fs.Int("min-score", 0, "ignore incidents scoring below this")
	perMinute := fs.Int("max-per-minute", 6, "notifications per minute before the rest are summarised")
	once := fs.Bool("once", false, "show what the log holds now and exit")
	dryRun := fs.Bool("dry-run", false, "print the notifications instead of sending them")
	if err := fs.Parse(interspersed(fs, args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return report.ExitOK
		}
		return report.ExitUsage
	}
	if fs.NArg() != 0 || *perMinute < 1 || *minScore < 0 || *logPath == "" {
		fs.Usage()
		return report.ExitUsage
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM) // audit:ok long-running desktop client stopped by signals
	defer stop()

	n := &notifier{
		log: *logPath, minScore: *minScore, perMinute: *perMinute, now: time.Now,
		seen: map[string]seenIncident{}, warn: func(format string, a ...any) { fmt.Fprintf(stderr, "cau notify: "+format+"\n", a...) },
	}
	if *dryRun {
		n.send = func(note dbusnotify.Notification) (uint32, error) {
			_, err := fmt.Fprintf(stdout, "[%s] %s\n%s\n\n", urgencyName(note.Urgency), note.Summary, note.Body)
			return 1, err
		}
	} else {
		sender, err := newPlatformNotifier()
		if err != nil {
			return fail(stderr, report.ExitScanFailed, "%v", err)
		}
		defer sender.close()
		n.send, n.markup = sender.notify, sender.markupSupport()
	}
	f := &follower{path: *logPath, fromStart: *fromStart}
	if *once {
		f.fromStart = true
		if err := f.poll(n.line); err != nil {
			return fail(stderr, report.ExitScanFailed, "%v", err)
		}
		n.flush()
		return report.ExitOK
	}
	n.run(ctx, f, time.Second)
	return report.ExitOK
}

// ── following the log ──────────────────────────────────────────────────────

// follower reads complete lines appended to a file, across rotation (a new
// file at the path) and truncation, without ever holding more than one line.
type follower struct {
	path      string
	fromStart bool

	f         *os.File
	fi        os.FileInfo
	off       int64
	partial   []byte
	oversized bool
	reopened  bool
}

func (fl *follower) poll(line func([]byte)) error {
	if fl.f == nil {
		f, fi, err := safefs.OpenNoFollow(fl.path)
		if err != nil {
			return err
		}
		fl.f, fl.fi, fl.off, fl.partial, fl.oversized = f, fi, 0, nil, false
		if !fl.fromStart && !fl.reopened {
			fl.off = fi.Size() // incidents from before this session are history
		}
		fl.reopened = true
	}
	if err := fl.drain(line); err != nil {
		return err
	}
	cur, err := os.Lstat(fl.path)
	switch {
	case err != nil || !os.SameFile(fl.fi, cur):
		// Rotated: what was left in the old file was drained above, and the
		// new one is read from its start.
		fl.f.Close()
		fl.f = nil
	case cur.Size() < fl.off:
		fl.off, fl.partial, fl.oversized = 0, nil, false
	}
	return nil
}

func (fl *follower) drain(line func([]byte)) error {
	buf := make([]byte, 64<<10)
	for {
		n, err := fl.f.ReadAt(buf, fl.off)
		fl.off += int64(n)
		chunk := buf[:n]
		for len(chunk) > 0 {
			i := bytes.IndexByte(chunk, '\n')
			if i < 0 {
				fl.keep(chunk)
				break
			}
			fl.keep(chunk[:i])
			if !fl.oversized && len(fl.partial) > 0 {
				line(fl.partial)
			}
			fl.partial, fl.oversized = fl.partial[:0], false
			chunk = chunk[i+1:]
		}
		if errors.Is(err, io.EOF) || n == 0 {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func (fl *follower) keep(b []byte) {
	if fl.oversized {
		return
	}
	if len(fl.partial)+len(b) > notifyMaxLine {
		fl.oversized, fl.partial = true, fl.partial[:0]
		return
	}
	fl.partial = append(fl.partial, b...)
}

// ── turning incidents into notifications ───────────────────────────────────

type seenIncident struct {
	score     int
	confirmed bool
}

type notifier struct {
	log       string
	minScore  int
	perMinute int
	markup    bool
	now       func() time.Time
	send      func(dbusnotify.Notification) (uint32, error)
	warn      func(string, ...any)

	seen       map[string]seenIncident
	sent       []time.Time
	suppressed int
	summaryID  uint32
	summaryAt  time.Time
	pending    []dbusnotify.Notification
	lastWarn   time.Time
}

func (n *notifier) line(b []byte) {
	var rec struct {
		Incident *correlate.Incident `json:"incident"`
		Actions  []string            `json:"actions"`
	}
	if json.Unmarshal(b, &rec) != nil || rec.Incident == nil || rec.Incident.ID == "" {
		return
	}
	inc := rec.Incident
	if inc.Score < n.minScore {
		return
	}
	prev, known := n.seen[inc.ID]
	if known && !(inc.Confirmed && !prev.confirmed) && inc.Score < prev.score+notifyRescore {
		return
	}
	if len(n.seen) >= notifySeenCap {
		n.seen = map[string]seenIncident{}
	}
	n.seen[inc.ID] = seenIncident{score: max(inc.Score, prev.score), confirmed: inc.Confirmed || prev.confirmed}
	n.enqueue(incidentNotification(inc, rec.Actions, n.markup))
}

func (n *notifier) enqueue(note dbusnotify.Notification) {
	now := n.now()
	keep := n.sent[:0]
	for _, t := range n.sent {
		if now.Sub(t) < time.Minute {
			keep = append(keep, t)
		}
	}
	n.sent = keep
	if len(n.sent) >= n.perMinute {
		n.suppressed++
		return
	}
	n.sent = append(n.sent, now)
	n.deliver(note)
}

func (n *notifier) deliver(note dbusnotify.Notification) {
	if _, err := n.send(note); err != nil {
		if len(n.pending) < notifyPendingCap {
			n.pending = append(n.pending, note)
		}
		if n.now().Sub(n.lastWarn) > time.Minute {
			n.lastWarn = n.now()
			n.warn("could not show a notification (%v); it is kept and retried", err)
		}
	}
}

// flush retries undelivered notifications and reports what the rate limit
// held back, in one notification that updates itself.
func (n *notifier) flush() {
	pending := n.pending
	n.pending = nil
	for _, note := range pending {
		n.deliver(note)
	}
	// The summary updates in place, but an update can pop up again, so a
	// flood refreshes it at most every notifySummaryGap.
	if n.suppressed == 0 || n.now().Sub(n.summaryAt) < notifySummaryGap {
		return
	}
	body := fmt.Sprintf("%d more incidents arrived too fast to show one by one. See %s.", n.suppressed, n.log)
	id, err := n.send(dbusnotify.Notification{AppName: "CAU", Replaces: n.summaryID, Icon: "security-low",
		Summary: "CAU: more incidents", Body: notifyText(body, 300, n.markup), Urgency: dbusnotify.UrgencyCritical, Timeout: 0})
	if err == nil {
		n.summaryID, n.suppressed, n.summaryAt = id, 0, n.now()
	}
}

func (n *notifier) run(ctx context.Context, f *follower, every time.Duration) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	var lastErr string
	for {
		if err := f.poll(n.line); err != nil {
			msg := err.Error()
			if errors.Is(err, fs.ErrPermission) {
				msg += "; add this user to the cau-alerts group and log in again"
			}
			if msg != lastErr && !errors.Is(err, fs.ErrNotExist) {
				n.warn("cannot read %s: %s (retrying)", f.path, msg)
			}
			lastErr = msg
		} else {
			lastErr = ""
		}
		n.flush()
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func incidentNotification(inc *correlate.Incident, actions []string, markup bool) dbusnotify.Notification {
	note := dbusnotify.Notification{AppName: "CAU", Icon: "security-medium", Urgency: dbusnotify.UrgencyNormal, Timeout: -1}
	summary := "CAU: suspicious activity"
	if inc.Confirmed {
		// A confirmed threat stays on screen until it is dismissed.
		note.Icon, note.Urgency, note.Timeout = "security-low", dbusnotify.UrgencyCritical, 0
		summary = "CAU: confirmed threat"
		if len(actions) > 0 {
			summary = "CAU stopped a confirmed threat"
		}
	}
	note.Summary = summary + " (score " + strconv.Itoa(inc.Score) + ")"
	var lines []string
	if inc.Why != "" {
		lines = append(lines, notifyText(inc.Why, 200, markup))
	}
	lines = append(lines, listLine("File", inc.Files, 2, 160, markup)...)
	if len(inc.PIDs) > 0 {
		pids := make([]string, 0, 4)
		for i, p := range inc.PIDs {
			if i == 4 {
				pids = append(pids, "…")
				break
			}
			pids = append(pids, strconv.Itoa(p))
		}
		lines = append(lines, "Process: "+strings.Join(pids, ", "))
	}
	lines = append(lines, listLine("Peer", inc.Peers, 2, 80, markup)...)
	if len(actions) > 0 {
		shown := actions
		if len(shown) > 3 {
			shown = shown[:3]
		}
		lines = append(lines, "Response: "+notifyText(strings.Join(shown, "; "), 200, markup))
	}
	note.Body = strings.Join(lines, "\n")
	return note
}

func listLine(label string, items []string, show, width int, markup bool) []string {
	var out []string
	for i, item := range items {
		if i == show {
			out = append(out, fmt.Sprintf("… and %d more", len(items)-show))
			break
		}
		out = append(out, label+": "+notifyText(item, width, markup))
	}
	return out
}

// notifyText makes attacker-influenced text safe to show. Control characters
// become spaces; the format characters that reorder or hide text (bidi
// overrides that turn "invoice‮fdp.exe" into "invoiceexe.pdf", zero-width
// joiners) are shown as their code points; the result is cut to width runes;
// and markup is escaped when the server would interpret it.
func notifyText(s string, width int, markup bool) string {
	var b strings.Builder
	runes := 0
	for _, r := range strings.ToValidUTF8(s, "�") {
		if runes >= width {
			b.WriteString("…")
			break
		}
		switch {
		case r == utf8.RuneError || unicode.IsControl(r):
			b.WriteByte(' ')
		case unicode.Is(unicode.Cf, r) || r == ' ' || r == ' ':
			fmt.Fprintf(&b, "[U+%04X]", r)
		case markup && r == '&':
			b.WriteString("&amp;")
		case markup && r == '<':
			b.WriteString("&lt;")
		case markup && r == '>':
			b.WriteString("&gt;")
		case markup && r == '"':
			b.WriteString("&quot;")
		case markup && r == '\'':
			b.WriteString("&#39;")
		default:
			b.WriteRune(r)
		}
		runes++
	}
	return b.String()
}

func urgencyName(u byte) string {
	switch u {
	case dbusnotify.UrgencyCritical:
		return "critical"
	case dbusnotify.UrgencyLow:
		return "low"
	}
	return "normal"
}

// ── the session bus ────────────────────────────────────────────────────────

type busSender struct {
	conn   *dbusnotify.Conn
	markup bool
}

func newBusSender() (*busSender, error) {
	b := &busSender{}
	if err := b.connect(); err != nil {
		return nil, err
	}
	return b, nil
}

func (b *busSender) connect() error {
	addr, err := dbusnotify.SessionAddress()
	if err != nil {
		return err
	}
	conn, err := dbusnotify.Dial(addr, 5*time.Second)
	if err != nil {
		return err
	}
	caps, err := conn.Capabilities()
	if err != nil {
		conn.Close()
		return err
	}
	b.conn, b.markup = conn, false
	for _, c := range caps {
		// Escaping is decided once, from what the server says it renders:
		// a server without markup would show "&lt;" literally.
		b.markup = b.markup || c == "body-markup"
	}
	return nil
}

// notify sends one notification, reconnecting once when the bus went away
// (a Plasma restart, a new login session).
func (b *busSender) notify(n dbusnotify.Notification) (uint32, error) {
	if b.conn != nil {
		if id, err := b.conn.Notify(n); err == nil {
			return id, nil
		}
		b.conn.Close()
		b.conn = nil
	}
	markup := b.markup
	if err := b.connect(); err != nil {
		return 0, err
	}
	if b.markup != markup {
		return 0, errors.New("notification server changed its markup support; the text was escaped for the old one")
	}
	return b.conn.Notify(n)
}

func (b *busSender) close() {
	if b.conn != nil {
		b.conn.Close()
	}
}
