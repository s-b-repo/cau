package dbusnotify

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseUnixAddress(t *testing.T) {
	cases := map[string]string{
		"unix:path=/run/user/1000/bus":         "/run/user/1000/bus",
		"unix:abstract=/tmp/dbus-x,guid=abc":   "@/tmp/dbus-x",
		"unix:path=/tmp/with%20space,guid=abc": "/tmp/with space",
	}
	for in, want := range cases {
		if got, ok := parseUnixAddress(in); !ok || got != want {
			t.Errorf("%s: got %q %v, want %q", in, got, ok, want)
		}
	}
	for _, bad := range []string{"tcp:host=localhost,port=1", "unix:", "nonsense"} {
		if _, ok := parseUnixAddress(bad); ok {
			t.Errorf("%s accepted", bad)
		}
	}
}

// call is one method call as the fake bus saw it.
type call struct {
	serial    uint32
	member    string
	signature string
	body      []byte
}

func readCall(t *testing.T, r io.Reader) call {
	t.Helper()
	fixed := make([]byte, 16)
	if _, err := io.ReadFull(r, fixed); err != nil {
		t.Fatalf("bus read: %v", err)
	}
	if fixed[0] != 'l' || fixed[1] != msgMethodCall || fixed[3] != 1 {
		t.Fatalf("bad call header % x", fixed[:4])
	}
	bodyLen, fieldsLen := binary.LittleEndian.Uint32(fixed[4:]), binary.LittleEndian.Uint32(fixed[12:])
	headerLen := 16 + int(fieldsLen)
	rest := make([]byte, (headerLen+7)&^7-16+int(bodyLen))
	if _, err := io.ReadFull(r, rest); err != nil {
		t.Fatal(err)
	}
	all := append(fixed, rest...)
	c := call{serial: binary.LittleEndian.Uint32(fixed[8:]), body: all[(headerLen+7)&^7:]}
	h := &decoder{b: all[:headerLen], p: 16, order: binary.LittleEndian}
	for h.p < headerLen {
		if h.align(8) != nil {
			break
		}
		code, _ := h.byte()
		sig, err := h.sig()
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case code == fieldMember:
			c.member, _ = h.str()
		case code == fieldSignature:
			c.signature, _ = h.sig()
		default:
			if err := h.skipValue(sig); err != nil {
				t.Fatal(err)
			}
		}
	}
	return c
}

func reply(kind byte, replyTo uint32, errName, signature string, body []byte) []byte {
	var h encoder
	h.b = append(h.b, 'l', kind, 0, 1)
	h.u32(uint32(len(body)))
	h.u32(1000 + replyTo)
	h.array(8, func() {
		h.align(8)
		h.byte(fieldReplySerial)
		h.sig("u")
		h.u32(replyTo)
		if errName != "" {
			h.align(8)
			h.byte(fieldErrorName)
			h.sig("s")
			h.str(errName)
		}
		if signature != "" {
			h.align(8)
			h.byte(fieldSignature)
			h.sig("g")
			h.sig(signature)
		}
	})
	h.align(8)
	return append(h.b, body...)
}

func fakeBus(t *testing.T, serve func(r *bufio.Reader, w net.Conn)) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "dbus")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "bus")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		nul, _ := r.ReadByte()
		line, _ := r.ReadString('\n')
		if nul != 0 || !strings.HasPrefix(line, "AUTH EXTERNAL ") {
			t.Errorf("bad auth %q", line)
			return
		}
		io.WriteString(c, "OK 0123456789abcdef0123456789abcdef\r\n")
		if begin, _ := r.ReadString('\n'); begin != "BEGIN\r\n" {
			t.Errorf("no BEGIN: %q", begin)
			return
		}
		hello := readCall(t, r)
		if hello.member != "Hello" {
			t.Errorf("first call %q, want Hello", hello.member)
		}
		// A signal before the reply must be skipped, not taken as the answer.
		var sig encoder
		sig.b = append(sig.b, 'l', 4, 0, 1)
		sig.u32(0)
		sig.u32(1)
		sig.array(8, func() {})
		sig.align(8)
		c.Write(sig.b)
		var name encoder
		name.str(":1.42")
		c.Write(reply(msgMethodReturn, hello.serial, "", "s", name.b))
		serve(r, c)
	}()
	return sock
}

func TestNotifyRoundTrip(t *testing.T) {
	got := make(chan Notification, 1)
	sock := fakeBus(t, func(r *bufio.Reader, w net.Conn) {
		caps := readCall(t, r)
		var arr encoder
		arr.array(4, func() { arr.str("body"); arr.str("body-markup") })
		w.Write(reply(msgMethodReturn, caps.serial, "", "as", arr.b))

		n := readCall(t, r)
		if n.member != "Notify" || n.signature != "susssasa{sv}i" {
			t.Errorf("call %s(%s)", n.member, n.signature)
		}
		d := &decoder{b: n.body, order: binary.LittleEndian}
		var out Notification
		out.AppName, _ = d.str()
		out.Replaces, _ = d.u32()
		out.Icon, _ = d.str()
		out.Summary, _ = d.str()
		out.Body, _ = d.str()
		if actions, err := d.stringArray(); err != nil || len(actions) != 0 {
			t.Errorf("actions %v %v", actions, err)
		}
		hintsLen, _ := d.u32()
		d.align(8)
		key, _ := d.str()
		vsig, _ := d.sig()
		out.Urgency, _ = d.byte()
		if key != "urgency" || vsig != "y" || hintsLen == 0 {
			t.Errorf("hints %q %q len %d", key, vsig, hintsLen)
		}
		timeout, _ := d.u32()
		out.Timeout = int32(timeout)
		got <- out
		var id encoder
		id.u32(7)
		w.Write(reply(msgMethodReturn, n.serial, "", "u", id.b))
	})
	c, err := Dial(sock, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	caps, err := c.Capabilities()
	if err != nil || len(caps) != 2 || caps[1] != "body-markup" {
		t.Fatalf("capabilities %v %v", caps, err)
	}
	want := Notification{AppName: "CAU", Replaces: 3, Icon: "security-high", Summary: "CAU: confirmed threat",
		Body: "file: /tmp/x\nwhy: ünïcode", Urgency: UrgencyCritical, Timeout: -1}
	id, err := c.Notify(want)
	if err != nil || id != 7 {
		t.Fatalf("notify id %d err %v", id, err)
	}
	if n := <-got; n != want {
		t.Fatalf("bus received %+v, want %+v", n, want)
	}
}

func TestNotifyErrorReply(t *testing.T) {
	sock := fakeBus(t, func(r *bufio.Reader, w net.Conn) {
		n := readCall(t, r)
		var msg encoder
		msg.str("no notification server")
		w.Write(reply(msgError, n.serial, "org.freedesktop.DBus.Error.ServiceUnknown", "s", msg.b))
	})
	c, err := Dial(sock, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Notify(Notification{Summary: "x"}); err == nil || !strings.Contains(err.Error(), "ServiceUnknown") {
		t.Fatalf("error reply not surfaced: %v", err)
	}
}

// A hostile or broken bus cannot make the client allocate without bound.
func TestReadMessageRejectsHugeLengths(t *testing.T) {
	msg := []byte{'l', msgMethodReturn, 0, 1, 0xff, 0xff, 0xff, 0x7f, 1, 0, 0, 0, 0, 0, 0, 0}
	if _, err := readMessage(strings.NewReader(string(msg))); err == nil {
		t.Fatal("accepted a 2 GiB body")
	}
}

// Live check against the desktop's own bus: dbus-daemon and dbus-broker drop
// a client that sends a malformed message, so this validates the encoding
// independently of the decoder above. Run with CAU_LIVE_DBUS=1.
func TestLiveSessionNotification(t *testing.T) {
	if os.Getenv("CAU_LIVE_DBUS") != "1" {
		t.Skip("set CAU_LIVE_DBUS=1 to post a real notification")
	}
	sock, err := SessionAddress()
	if err != nil {
		t.Fatal(err)
	}
	c, err := Dial(sock, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	caps, err := c.Capabilities()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("server capabilities: %v", caps)
	id, err := c.Notify(Notification{AppName: "CAU", Icon: "security-medium", Summary: "CAU notification test",
		Body: "This is a test from the CAU test suite. <b>markup</b> &amp; ünïcode", Urgency: UrgencyNormal, Timeout: 8000})
	if err != nil || id == 0 {
		t.Fatalf("notify id %d err %v", id, err)
	}
	t.Logf("notification id %d", id)
}
