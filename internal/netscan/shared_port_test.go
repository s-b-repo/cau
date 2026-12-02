package netscan

import (
	"strings"
	"testing"
)

// NOVEL-003's engine half: two listeners on one port are not one program. The
// benign shapes must stay quiet — one binary's own workers under SO_REUSEPORT,
// and the same port served inside a different network namespace — and the
// finding must name both binders, including the one whose holder could not be
// read.
func TestAPortWithTwoBindersIsReconciled(t *testing.T) {
	listen := func(f *fakeProc, ns string, port int, inode string) {
		f.sock(ns, "tcp", hexEP(t, "0.0.0.0", port), hexEP(t, "0.0.0.0", 0), "0A", inode)
	}
	f := newFakeProc(t)
	f.proc(1, "systemd", "/usr/lib/systemd/systemd", "ns1")
	f.proc(700, "nginx", "/usr/sbin/nginx", "ns1", "5001")
	f.proc(814, "sh", "/dev/shm/.hidden", "ns1", "5002")
	listen(f, "ns1", 80, "5001")
	listen(f, "ns1", 80, "5002")
	res := Scan(Options{ProcRoot: f.build(), EtcRoot: etcDir(t, "", "")})
	got := has(res, "netscan.listen.shared-port")
	if got == nil {
		t.Fatalf("two binders on one port must be reported: %v", classes(res))
	}
	if got.Port != 80 {
		t.Errorf("port = %d, want 80", got.Port)
	}
	for _, want := range []string{"/usr/sbin/nginx", "/dev/shm/.hidden", "pid 814"} {
		if !strings.Contains(got.Detail, want) {
			t.Errorf("detail lacks %q: %q", want, got.Detail)
		}
	}
}

// The same binder seen on both address families is one program, not two, and
// a report that named nothing but the port showed the same pair twice: the
// finding must say which listener on which address each binder is.
func TestTheFindingNamesEachListener(t *testing.T) {
	f := newFakeProc(t)
	f.proc(1, "systemd", "/usr/lib/systemd/systemd", "ns1")
	f.proc(1688, "kdeconnectd", "/usr/bin/kdeconnectd", "ns1", "5101")
	f.proc(4242, "nc", "/tmp/nc", "ns1", "5102")
	f.sock("ns1", "tcp", hexEP(t, "127.0.0.1", 5353), hexEP(t, "0.0.0.0", 0), "0A", "5101")
	f.sock("ns1", "tcp", hexEP(t, "0.0.0.0", 5353), hexEP(t, "0.0.0.0", 0), "0A", "5102")
	res := Scan(Options{ProcRoot: f.build(), EtcRoot: etcDir(t, "", "")})
	var hits []Finding
	for _, fl := range res.Flagged {
		if fl.Class == "netscan.listen.shared-port" {
			hits = append(hits, fl)
		}
	}
	if len(hits) != 1 {
		t.Fatalf("one port, one group, one finding: got %d (%v)", len(hits), classes(res))
	}
	for _, want := range []string{"127.0.0.1:5353", "0.0.0.0:5353", "/usr/bin/kdeconnectd pid 1688", "/tmp/nc pid 4242", "tcp "} {
		if !strings.Contains(hits[0].Detail, want) {
			t.Errorf("detail lacks %q: %q", want, hits[0].Detail)
		}
	}
}

// mDNS is the protocol that expects many binders: every responder binds UDP
// 5353 with SO_REUSEPORT, and the first live measurement of this check produced
// avahi-daemon and kdeconnectd sharing it and nothing else. A port the protocol
// shares is the network working, not the port-sharing shape.
func TestTheMDNSPortIsNotPortSharing(t *testing.T) {
	f := newFakeProc(t)
	f.proc(1, "systemd", "/usr/lib/systemd/systemd", "ns1")
	f.proc(925, "avahi-daemon", "/usr/sbin/avahi-daemon", "ns1", "6001")
	f.proc(1688, "kdeconnectd", "/usr/bin/kdeconnectd", "ns1", "6002")
	f.sock("ns1", "udp", hexEP(t, "0.0.0.0", 5353), hexEP(t, "0.0.0.0", 0), "07", "6001")
	f.sock("ns1", "udp", hexEP(t, "0.0.0.0", 5353), hexEP(t, "0.0.0.0", 0), "07", "6002")
	res := Scan(Options{ProcRoot: f.build(), EtcRoot: etcDir(t, "", "")})
	if got := has(res, "netscan.listen.shared-port"); got != nil {
		t.Errorf("mDNS responders reported as port sharing: %+v", got)
	}
	// The port beside it is not mDNS, and the same two binders on it are the
	// shape: the exclusion is the port's, not a blanket one.
	f.proc(1689, "kdeconnectd", "/usr/bin/kdeconnectd", "ns1", "6003")
	f.sock("ns1", "udp", hexEP(t, "0.0.0.0", 5354), hexEP(t, "0.0.0.0", 0), "07", "6003")
	f.sock("ns1", "udp", hexEP(t, "0.0.0.0", 5354), hexEP(t, "0.0.0.0", 0), "07", "6004")
	res = Scan(Options{ProcRoot: f.build(), EtcRoot: etcDir(t, "", "")})
	if got := has(res, "netscan.listen.shared-port"); got == nil {
		t.Error("two binders on a non-mDNS port must still be reported")
	}
}

// One binary's own workers under SO_REUSEPORT are the documented benign shape:
// the same executable is one binder however many sockets it holds.
func TestOneProgramsWorkersAreNotPortSharing(t *testing.T) {
	f := newFakeProc(t)
	f.proc(1, "systemd", "/usr/lib/systemd/systemd", "ns1")
	f.proc(700, "nginx", "/usr/sbin/nginx", "ns1", "5001", "5002", "5003")
	f.sock("ns1", "tcp", hexEP(t, "0.0.0.0", 80), hexEP(t, "0.0.0.0", 0), "0A", "5001")
	f.sock("ns1", "tcp", hexEP(t, "0.0.0.0", 80), hexEP(t, "0.0.0.0", 0), "0A", "5002")
	f.sock("ns1", "tcp", hexEP(t, "0.0.0.0", 80), hexEP(t, "0.0.0.0", 0), "0A", "5003")
	res := Scan(Options{ProcRoot: f.build(), EtcRoot: etcDir(t, "", "")})
	if got := has(res, "netscan.listen.shared-port"); got != nil {
		t.Errorf("workers of one program reported as sharing: %+v", got)
	}
}

// A container's socket lives in that container's namespace: the grouping is
// keyed by namespace, so a published port is not this signal.
func TestTheSamePortInAnotherNamespaceIsNotSharing(t *testing.T) {
	f := newFakeProc(t)
	f.proc(1, "systemd", "/usr/lib/systemd/systemd", "ns1")
	f.proc(700, "nginx", "/usr/sbin/nginx", "ns1", "5001")
	f.sock("ns1", "tcp", hexEP(t, "0.0.0.0", 80), hexEP(t, "0.0.0.0", 0), "0A", "5001")
	f.proc(2, "systemd", "/usr/lib/systemd/systemd", "ns2")
	f.proc(900, "httpd", "/usr/sbin/httpd", "ns2", "6001")
	f.sock("ns2", "tcp", hexEP(t, "0.0.0.0", 80), hexEP(t, "0.0.0.0", 0), "0A", "6001")
	res := Scan(Options{ProcRoot: f.build(), EtcRoot: etcDir(t, "", "")})
	if got := has(res, "netscan.listen.shared-port"); got != nil {
		t.Errorf("the same port in two namespaces reported as sharing: %+v", got)
	}
}

// Without root the second binder's executable often cannot be read. One
// nameless socket beside nothing is not a reconciliation, but one beside a
// named service is the shape this whole check exists for.
func TestAnUnattributedSecondBinderStillCounts(t *testing.T) {
	f := newFakeProc(t)
	f.proc(1, "systemd", "/usr/lib/systemd/systemd", "ns1")
	f.proc(700, "nginx", "/usr/sbin/nginx", "ns1", "5001")
	f.sock("ns1", "tcp", hexEP(t, "0.0.0.0", 443), hexEP(t, "0.0.0.0", 0), "0A", "5001")
	// No proc holds 5002: the holder was not readable.
	f.sock("ns1", "tcp", hexEP(t, "0.0.0.0", 443), hexEP(t, "0.0.0.0", 0), "0A", "5002")
	res := Scan(Options{ProcRoot: f.build(), EtcRoot: etcDir(t, "", "")})
	got := has(res, "netscan.listen.shared-port")
	if got == nil {
		t.Fatalf("a nameless second binder beside a named service must be reported: %v", classes(res))
	}
	if !strings.Contains(got.Detail, "not readable") {
		t.Errorf("the unreadable holder must be named as such: %q", got.Detail)
	}
}

// Two nameless listeners on one port are two sockets this host cannot name:
// with no anchor the reconciliation has nothing to reconcile against, and it
// says nothing rather than guessing.
func TestTwoUnattributedListenersSayNothing(t *testing.T) {
	f := newFakeProc(t)
	f.proc(1, "systemd", "/usr/lib/systemd/systemd", "ns1")
	f.sock("ns1", "tcp", hexEP(t, "0.0.0.0", 8080), hexEP(t, "0.0.0.0", 0), "0A", "5001")
	f.sock("ns1", "tcp", hexEP(t, "0.0.0.0", 8080), hexEP(t, "0.0.0.0", 0), "0A", "5002")
	res := Scan(Options{ProcRoot: f.build(), EtcRoot: etcDir(t, "", "")})
	if got := has(res, "netscan.listen.shared-port"); got != nil {
		t.Errorf("two unreadable holders reported as a reconciliation: %+v", got)
	}
}
