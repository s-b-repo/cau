// Package dbusnotify posts desktop notifications through the freedesktop
// notification service (org.freedesktop.Notifications) on the session bus,
// which KDE Plasma, GNOME and most other desktops implement.
//
// It speaks the small part of the D-Bus wire protocol that needs: EXTERNAL
// authentication on a unix socket, and method calls with string, uint32,
// int32, byte, string-array and string-to-variant arguments. Doing that here
// rather than running notify-send or busctl means there is no helper to find
// on PATH and no command line for alert text (which can come from an
// attacker: a file name, a peer) to be parsed by.
package dbusnotify

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	msgMethodCall   = 1
	msgMethodReturn = 2
	msgError        = 3

	fieldPath        = 1
	fieldInterface   = 2
	fieldMember      = 3
	fieldErrorName   = 4
	fieldReplySerial = 5
	fieldDestination = 6
	fieldSignature   = 8

	maxHeaderFields = 64 << 10
	maxBody         = 1 << 20
	maxSkipped      = 256
)

// Urgency levels of the notification specification.
const (
	UrgencyLow      byte = 0
	UrgencyNormal   byte = 1
	UrgencyCritical byte = 2
)

// Notification is one desktop notification.
type Notification struct {
	AppName  string
	Replaces uint32
	Icon     string
	Summary  string
	Body     string
	Urgency  byte
	// Timeout in milliseconds: -1 leaves it to the server, 0 never expires.
	Timeout int32
}

// Conn is an authenticated session-bus connection.
type Conn struct {
	c       net.Conn
	r       *bufio.Reader
	serial  uint32
	timeout time.Duration
}

// SessionAddress returns the session bus socket to dial: the unix path or
// abstract name from DBUS_SESSION_BUS_ADDRESS, else $XDG_RUNTIME_DIR/bus.
func SessionAddress() (string, error) {
	if env := os.Getenv("DBUS_SESSION_BUS_ADDRESS"); env != "" {
		for _, addr := range strings.Split(env, ";") {
			if a, ok := parseUnixAddress(addr); ok {
				return a, nil
			}
		}
		return "", fmt.Errorf("dbusnotify: no unix socket in DBUS_SESSION_BUS_ADDRESS %q", env)
	}
	if dir := os.Getenv("XDG_RUNTIME_DIR"); dir != "" {
		return dir + "/bus", nil
	}
	return "", errors.New("dbusnotify: no session bus: neither DBUS_SESSION_BUS_ADDRESS nor XDG_RUNTIME_DIR is set")
}

func parseUnixAddress(addr string) (string, bool) {
	transport, params, ok := strings.Cut(strings.TrimSpace(addr), ":")
	if !ok || transport != "unix" {
		return "", false
	}
	for _, kv := range strings.Split(params, ",") {
		k, v, _ := strings.Cut(kv, "=")
		value, err := url.PathUnescape(v)
		if err != nil || value == "" {
			continue
		}
		switch k {
		case "path":
			return value, true
		case "abstract":
			return "@" + value, true
		}
	}
	return "", false
}

// Dial connects to the socket, authenticates as this process's user and
// registers with the bus. Every later read and write is bounded by timeout.
func Dial(socket string, timeout time.Duration) (*Conn, error) {
	c, err := net.DialTimeout("unix", socket, timeout)
	if err != nil {
		return nil, fmt.Errorf("dbusnotify: connect to session bus: %w", err)
	}
	conn := &Conn{c: c, r: bufio.NewReaderSize(c, 4096), timeout: timeout}
	if err := conn.auth(); err != nil {
		c.Close()
		return nil, err
	}
	if _, err := conn.call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "Hello", "", nil); err != nil {
		c.Close()
		return nil, fmt.Errorf("dbusnotify: register with session bus: %w", err)
	}
	return conn, nil
}

// Close closes the connection.
func (c *Conn) Close() error { return c.c.Close() }

func (c *Conn) auth() error {
	if err := c.c.SetDeadline(time.Now().Add(c.timeout)); err != nil {
		return fmt.Errorf("dbusnotify: set auth deadline: %w", err)
	}
	uid := hex.EncodeToString([]byte(strconv.Itoa(os.Getuid())))
	if _, err := io.WriteString(c.c, "\x00AUTH EXTERNAL "+uid+"\r\n"); err != nil {
		return fmt.Errorf("dbusnotify: authenticate: %w", err)
	}
	line, err := c.readAuthLine()
	if err != nil {
		return err
	}
	if !strings.HasPrefix(line, "OK ") {
		return fmt.Errorf("dbusnotify: session bus refused authentication: %q", line)
	}
	if _, err := io.WriteString(c.c, "BEGIN\r\n"); err != nil {
		return fmt.Errorf("dbusnotify: authenticate: %w", err)
	}
	return nil
}

func (c *Conn) readAuthLine() (string, error) {
	var b []byte
	for len(b) < 512 {
		ch, err := c.r.ReadByte()
		if err != nil {
			return "", fmt.Errorf("dbusnotify: authenticate: %w", err)
		}
		b = append(b, ch)
		if line, done := bytes.CutSuffix(b, []byte("\r\n")); done {
			return string(line), nil
		}
	}
	return "", errors.New("dbusnotify: authentication reply too long")
}

const (
	notifyDest  = "org.freedesktop.Notifications"
	notifyPath  = "/org/freedesktop/Notifications"
	notifyIface = "org.freedesktop.Notifications"
)

// Capabilities returns what the notification server supports, such as
// "body" and "body-markup".
func (c *Conn) Capabilities() ([]string, error) {
	body, err := c.call(notifyDest, notifyPath, notifyIface, "GetCapabilities", "", nil)
	if err != nil {
		return nil, err
	}
	return body.stringArray()
}

// Notify shows n and returns the server's id for it, which a later
// notification can pass as Replaces to update it in place.
func (c *Conn) Notify(n Notification) (uint32, error) {
	var e encoder
	e.str(n.AppName)
	e.u32(n.Replaces)
	e.str(n.Icon)
	e.str(n.Summary)
	e.str(n.Body)
	e.array(4, func() {}) // no actions: a click must not run anything
	e.array(8, func() {
		e.align(8)
		e.str("urgency")
		e.sig("y")
		e.byte(n.Urgency)
	})
	e.i32(n.Timeout)
	body, err := c.call(notifyDest, notifyPath, notifyIface, "Notify", "susssasa{sv}i", e.b)
	if err != nil {
		return 0, err
	}
	return body.u32()
}

// call sends a method call and returns the reply body, skipping signals and
// unrelated messages the bus sends meanwhile.
func (c *Conn) call(dest, path, iface, member, signature string, body []byte) (*decoder, error) {
	c.serial++
	serial := c.serial
	msg := marshalCall(serial, dest, path, iface, member, signature, body)
	if err := c.c.SetDeadline(time.Now().Add(c.timeout)); err != nil {
		return nil, fmt.Errorf("dbusnotify: set deadline for %s: %w", member, err)
	}
	if _, err := c.c.Write(msg); err != nil {
		return nil, fmt.Errorf("dbusnotify: send %s: %w", member, err)
	}
	for range maxSkipped {
		reply, err := readMessage(c.r)
		if err != nil {
			return nil, fmt.Errorf("dbusnotify: read reply to %s: %w", member, err)
		}
		if reply.replySerial != serial || (reply.kind != msgMethodReturn && reply.kind != msgError) {
			continue
		}
		if reply.kind == msgError {
			text, _ := reply.body.str()
			return nil, fmt.Errorf("dbusnotify: %s failed: %s: %s", member, reply.errorName, text)
		}
		return reply.body, nil
	}
	return nil, fmt.Errorf("dbusnotify: no reply to %s among %d messages", member, maxSkipped)
}

// ── marshalling (little endian) ────────────────────────────────────────────

type encoder struct{ b []byte }

func (e *encoder) align(n int) {
	for len(e.b)%n != 0 {
		e.b = append(e.b, 0)
	}
}
func (e *encoder) byte(v byte) { e.b = append(e.b, v) }
func (e *encoder) u32(v uint32) {
	e.align(4)
	e.b = binary.LittleEndian.AppendUint32(e.b, v)
}
func (e *encoder) i32(v int32) { e.u32(uint32(v)) }
func (e *encoder) str(s string) {
	s = strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "�")
	e.u32(uint32(len(s)))
	e.b = append(e.b, s...)
	e.b = append(e.b, 0)
}
func (e *encoder) sig(s string) {
	e.b = append(e.b, byte(len(s)))
	e.b = append(e.b, s...)
	e.b = append(e.b, 0)
}

// array writes a length-prefixed array whose elements align to elem. The
// padding between the length and the first element is not counted.
func (e *encoder) array(elem int, items func()) {
	e.align(4)
	at := len(e.b)
	e.b = append(e.b, 0, 0, 0, 0)
	e.align(elem)
	start := len(e.b)
	items()
	binary.LittleEndian.PutUint32(e.b[at:], uint32(len(e.b)-start))
}

func marshalCall(serial uint32, dest, path, iface, member, signature string, body []byte) []byte {
	var h encoder
	h.b = append(h.b, 'l', msgMethodCall, 0, 1)
	h.u32(uint32(len(body)))
	h.u32(serial)
	field := func(code byte, sig, value string) {
		h.align(8)
		h.byte(code)
		h.sig(sig)
		if sig == "g" {
			h.sig(value)
		} else {
			h.str(value)
		}
	}
	h.array(8, func() {
		field(fieldPath, "o", path)
		field(fieldInterface, "s", iface)
		field(fieldMember, "s", member)
		field(fieldDestination, "s", dest)
		if signature != "" {
			field(fieldSignature, "g", signature)
		}
	})
	h.align(8)
	return append(h.b, body...)
}

// ── unmarshalling ──────────────────────────────────────────────────────────

type message struct {
	kind        byte
	replySerial uint32
	errorName   string
	body        *decoder
}

type decoder struct {
	b     []byte
	p     int
	order binary.ByteOrder
}

var errShort = errors.New("message truncated")

func (d *decoder) align(n int) error {
	for d.p%n != 0 {
		if d.p >= len(d.b) {
			return errShort
		}
		d.p++
	}
	return nil
}

func (d *decoder) byte() (byte, error) {
	if d.p >= len(d.b) {
		return 0, errShort
	}
	d.p++
	return d.b[d.p-1], nil
}

func (d *decoder) u32() (uint32, error) {
	if err := d.align(4); err != nil {
		return 0, err
	}
	if d.p+4 > len(d.b) {
		return 0, errShort
	}
	d.p += 4
	return d.order.Uint32(d.b[d.p-4:]), nil
}

func (d *decoder) str() (string, error) {
	n, err := d.u32()
	if err != nil {
		return "", err
	}
	if uint64(d.p)+uint64(n)+1 > uint64(len(d.b)) {
		return "", errShort
	}
	s := string(d.b[d.p : d.p+int(n)])
	d.p += int(n) + 1
	return s, nil
}

func (d *decoder) sig() (string, error) {
	n, err := d.byte()
	if err != nil {
		return "", err
	}
	if d.p+int(n)+1 > len(d.b) {
		return "", errShort
	}
	s := string(d.b[d.p : d.p+int(n)])
	d.p += int(n) + 1
	return s, nil
}

func (d *decoder) stringArray() ([]string, error) {
	n, err := d.u32()
	if err != nil {
		return nil, err
	}
	end := d.p + int(n)
	if n > maxBody || end > len(d.b) {
		return nil, errShort
	}
	var out []string
	for d.p < end {
		s, err := d.str()
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

// skipValue steps over one header-field value of a basic type.
func (d *decoder) skipValue(sig string) error {
	switch sig {
	case "y":
		_, err := d.byte()
		return err
	case "u", "i", "b":
		_, err := d.u32()
		return err
	case "s", "o":
		_, err := d.str()
		return err
	case "g":
		_, err := d.sig()
		return err
	}
	return fmt.Errorf("unexpected header field type %q", sig)
}

func readMessage(r io.Reader) (*message, error) {
	fixed := make([]byte, 16)
	if _, err := io.ReadFull(r, fixed); err != nil {
		return nil, err
	}
	var order binary.ByteOrder
	switch fixed[0] {
	case 'l':
		order = binary.LittleEndian
	case 'B':
		order = binary.BigEndian
	default:
		return nil, fmt.Errorf("bad byte order %q", fixed[0])
	}
	bodyLen, fieldsLen := order.Uint32(fixed[4:]), order.Uint32(fixed[12:])
	if fieldsLen > maxHeaderFields || bodyLen > maxBody {
		return nil, fmt.Errorf("message too large (%d header, %d body bytes)", fieldsLen, bodyLen)
	}
	headerLen := 16 + int(fieldsLen)
	padded := (headerLen + 7) &^ 7
	rest := make([]byte, padded-16+int(bodyLen))
	if _, err := io.ReadFull(r, rest); err != nil {
		return nil, err
	}
	all := append(fixed, rest...)
	m := &message{kind: fixed[1]}
	h := &decoder{b: all[:headerLen], p: 16, order: order}
	for h.p < headerLen {
		if err := h.align(8); err != nil {
			break
		}
		code, err := h.byte()
		if err != nil {
			return nil, err
		}
		sig, err := h.sig()
		if err != nil {
			return nil, err
		}
		switch {
		case code == fieldReplySerial && sig == "u":
			if m.replySerial, err = h.u32(); err != nil {
				return nil, err
			}
		case code == fieldErrorName && sig == "s":
			if m.errorName, err = h.str(); err != nil {
				return nil, err
			}
		default:
			if err := h.skipValue(sig); err != nil {
				return nil, err
			}
		}
	}
	m.body = &decoder{b: all[padded:], order: order}
	return m, nil
}
