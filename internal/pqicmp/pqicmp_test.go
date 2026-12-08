package pqicmp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestHybridPQSealOpenAndKeys(t *testing.T) {
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}

	// Key serialization & file round-trip.
	dir := t.TempDir()
	privPath := filepath.Join(dir, "dash.key")
	pubPath := filepath.Join(dir, "dash.pub")
	if err := WriteKeyFile(privPath, priv.MarshalText(), 0o600); err != nil {
		t.Fatalf("WriteKeyFile priv: %v", err)
	}
	if err := WriteKeyFile(pubPath, pub.MarshalText(), 0o644); err != nil {
		t.Fatalf("WriteKeyFile pub: %v", err)
	}
	priv2, err := LoadPrivateKeyFile(privPath)
	if err != nil {
		t.Fatalf("LoadPrivateKeyFile: %v", err)
	}
	pub2, err := LoadPublicKeyFile(pubPath)
	if err != nil {
		t.Fatalf("LoadPublicKeyFile: %v", err)
	}

	sigPub, sigPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}

	cases := []struct {
		name string
		msg  []byte
	}{
		{"small", []byte(`{"alert":"tiny"}`)},
		{"compressible", bytes.Repeat([]byte(`{"event":"process_exec","severity":"critical"}`), 200)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			aad := []byte("stream-42-msg-7")
			sealed, err := Seal(pub2, sigPriv, aad, tc.msg)
			if err != nil {
				t.Fatalf("Seal: %v", err)
			}
			got, err := Open(priv2, sigPub, aad, sealed)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			if !bytes.Equal(got, tc.msg) {
				t.Fatalf("plaintext mismatch: got %d bytes want %d", len(got), len(tc.msg))
			}

			// Tampered AAD must fail.
			if _, err := Open(priv2, sigPub, []byte("wrong-aad"), sealed); err == nil {
				t.Fatal("expected AAD mismatch failure")
			}
			// Tampered ciphertext must fail.
			bad := append([]byte(nil), sealed...)
			bad[len(bad)-70] ^= 0xFF
			if _, err := Open(priv2, sigPub, aad, bad); err == nil {
				t.Fatal("expected tampered envelope failure")
			}
			// Wrong recipient private key must fail.
			otherPriv, _, err := GenerateKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Open(otherPriv, sigPub, aad, sealed); err == nil {
				t.Fatal("expected wrong private key failure")
			}
		})
	}

	// Missing signature when verifyKey is required must fail.
	unsigned, err := Seal(pub, nil, nil, []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(priv, sigPub, nil, unsigned); err != ErrBadSignature {
		t.Fatalf("expected ErrBadSignature, got %v", err)
	}
}

func TestICMPEchoWireFormat(t *testing.T) {
	payload := []byte("cau-pq-icmp-frame")
	raw := MarshalICMPEcho(false, false, 0xCA01, 42, payload)
	isReply, id, seq, got, err := ParseICMPEcho(false, raw)
	if err != nil {
		t.Fatalf("ParseICMPEcho v4: %v", err)
	}
	if isReply || id != 0xCA01 || seq != 42 || !bytes.Equal(got, payload) {
		t.Fatalf("unexpected v4 parse: reply=%v id=%x seq=%d payload=%q", isReply, id, seq, got)
	}
	// Flip a bit -> checksum must fail.
	raw[len(raw)-1] ^= 0x01
	if _, _, _, _, err := ParseICMPEcho(false, raw); err != ErrBadCRC {
		t.Fatalf("expected ErrBadCRC on corrupted IPv4 ICMP, got %v", err)
	}

	// IPv6 Echo round-trip.
	raw6 := MarshalICMPEcho(true, true, 0xCA02, 7, payload)
	isReply, id, seq, got, err = ParseICMPEcho(true, raw6)
	if err != nil || !isReply || id != 0xCA02 || seq != 7 || !bytes.Equal(got, payload) {
		t.Fatalf("unexpected v6 parse: err=%v reply=%v id=%x seq=%d", err, isReply, id, seq)
	}
}

func TestQUICFECFourPacketRecovery(t *testing.T) {
	// Large payload spanning multiple 4-packet stripes.
	msg := bytes.Repeat([]byte("CAU-POST-QUANTUM-QUIC-FEC-PAYLOAD-"), 317) // ~10.7 KB

	// Drop ANY 1 of the 4 shards (0, 1, 2, or parity 3) in every stripe.
	for dropShard := 0; dropShard < TotalShards; dropShard++ {
		packets, err := EncodeStripes(0x1122334455667788, uint32(dropShard+1), msg, 512)
		if err != nil {
			t.Fatalf("EncodeStripes: %v", err)
		}
		if len(packets)%TotalShards != 0 {
			t.Fatalf("expected multiple of 4 packets, got %d", len(packets))
		}

		// Deliver out of order (reverse) while dropping dropShard from EVERY stripe.
		reasm := NewReassembler(10 * time.Second)
		var recovered []byte
		var usedFEC bool
		var done bool
		for i := len(packets) - 1; i >= 0; i-- {
			p := packets[i]
			p.ChannelID = uint16(p.ShardIndex)
			if int(p.ShardIndex) == dropShard {
				continue
			}
			_, _, out, rec, ok, err := reasm.FeedRaw(p.Marshal())
			if err != nil {
				t.Fatalf("FeedRaw: %v", err)
			}
			if ok {
				recovered = out
				usedFEC = rec
				done = true
			}
		}
		if !done {
			t.Fatalf("dropShard=%d: message did not complete", dropShard)
		}
		if !bytes.Equal(recovered, msg) {
			t.Fatalf("dropShard=%d: recovered bytes mismatch", dropShard)
		}
		wantFEC := dropShard < DataShards
		if usedFEC != wantFEC {
			t.Fatalf("dropShard=%d: usedFEC=%v want %v", dropShard, usedFEC, wantFEC)
		}
	}

	// Corrupt 1 shard (CRC-32C mismatch) while other 3 are intact -> still recovers 100%!
	packets, err := EncodeStripes(99, 1, msg, 512)
	if err != nil {
		t.Fatal(err)
	}
	reasm := NewReassembler(10 * time.Second)
	var done bool
	var out []byte
	for _, p := range packets {
		wire := p.Marshal()
		if p.ShardIndex == 1 {
			wire[len(wire)-1] ^= 0xAA // corrupt shard 1 in every stripe
		}
		_, _, payload, _, ok, err := reasm.FeedRaw(wire)
		if p.ShardIndex == 1 {
			if err != ErrBadCRC {
				t.Fatalf("expected ErrBadCRC on corrupted shard, got %v", err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("unexpected error on intact shard: %v", err)
		}
		if ok {
			done = true
			out = payload
		}
	}
	if !done || !bytes.Equal(out, msg) {
		t.Fatal("failed to recover message after 1 corrupted shard per stripe")
	}
	st := reasm.Stats()
	if st.ShardsCorrupted == 0 || st.StripesRecoveredFEC == 0 {
		t.Fatalf("expected corrupted and FEC recovery stats > 0, got %+v", st)
	}

	// Dropping 2 of 4 shards in a stripe must NOT complete.
	reasm2 := NewReassembler(10 * time.Second)
	for _, p := range packets {
		if p.ShardIndex == 0 || p.ShardIndex == 1 {
			continue
		}
		_, _, _, _, ok, err := reasm2.FeedRaw(p.Marshal())
		if err != nil {
			t.Fatal(err)
		}
		if ok {
			t.Fatal("should not complete when 2 of 4 shards are missing")
		}
	}
}

// lossyMemTransport is an in-memory multi-channel ICMP PacketTransport that can
// blackhole an entire ICMP channel (e.g. channel 2) to prove 1-of-4 resilience.
type lossyMemTransport struct {
	dropICMPID uint16
	ch         chan memFrame
	closed     chan struct{}
	once       sync.Once
}

type memFrame struct {
	from    string
	icmpID  uint16
	seq     uint16
	payload []byte
}

func newLossyMemTransport(dropICMPID uint16) *lossyMemTransport {
	return &lossyMemTransport{
		dropICMPID: dropICMPID,
		ch:         make(chan memFrame, 256),
		closed:     make(chan struct{}),
	}
}

func (m *lossyMemTransport) SendEcho(ctx context.Context, target string, icmpID, seq uint16, payload []byte) error {
	if icmpID == m.dropICMPID {
		// Simulate silent network drop of an entire ICMP channel!
		return nil
	}
	frame := MarshalICMPEcho(false, false, icmpID, seq, payload)
	_, id, sq, pl, err := ParseICMPEcho(false, frame)
	if err != nil {
		return err
	}
	select {
	case m.ch <- memFrame{from: "10.0.0.42", icmpID: id, seq: sq, payload: append([]byte(nil), pl...)}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-m.closed:
		return context.Canceled
	}
}

func (m *lossyMemTransport) RecvEcho(ctx context.Context) (string, uint16, uint16, []byte, error) {
	select {
	case f := <-m.ch:
		return f.from, f.icmpID, f.seq, f.payload, nil
	case <-ctx.Done():
		return "", 0, 0, nil, ctx.Err()
	case <-m.closed:
		return "", 0, 0, nil, context.Canceled
	}
}

func (m *lossyMemTransport) Close() error {
	m.once.Do(func() { close(m.closed) })
	return nil
}

func TestMultiChannelICMPWithDeadChannelAndDashboard(t *testing.T) {
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	sigPub, sigPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// Blackhole Channel 2 (ICMP ID DefaultBaseICMPID + 2) completely!
	tr := newLossyMemTransport(DefaultBaseICMPID + 2)
	defer tr.Close()

	logFile := filepath.Join(t.TempDir(), "alerts.jsonl")
	dash, err := NewDashboard(DashboardOptions{
		PrivateKey:   priv,
		VerifySender: sigPub,
		Transport:    tr,
		APIToken:     "secret-token-123",
		LogPath:      logFile,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = dash.ServeICMP(ctx) }()

	sender, err := NewSender(SenderOptions{
		Targets:   []string{"10.0.0.1"},
		Recipient: pub,
		Signer:    sigPriv,
		Channels:  4,
		Transport: tr,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Send 3 alerts over 4 ICMP channels while Channel 2 is 100% dead.
	events := []map[string]any{
		{"severity": "critical", "rule": "behavior.ransomware", "host": "win-01"},
		{"severity": "high", "rule": "ai.mcp-poison", "host": "mac-02"},
		{"severity": "high", "rule": "android.apk-spyware", "host": "pixel-03"},
	}
	delivered, err := sender.Send(ctx, events)
	if err != nil || delivered != len(events) {
		t.Fatalf("sender.Send: delivered=%d err=%v", delivered, err)
	}

	// Wait for all 3 alerts to be reconstructed and decrypted.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if len(dash.Alerts(10)) == len(events) {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	alerts := dash.Alerts(10)
	if len(alerts) != len(events) {
		t.Fatalf("got %d alerts on dashboard, want %d (health=%+v)", len(alerts), len(events), dash.Health())
	}
	for _, a := range alerts {
		if !a.RecoveredByFEC {
			t.Fatalf("expected RecoveredByFEC=true since channel 2 is dead, got %+v", a)
		}
		if a.CipherSuite != CipherSuite {
			t.Fatalf("unexpected cipher suite: %q", a.CipherSuite)
		}
	}

	h := dash.Health()
	if h.Reassembly.StripesRecoveredFEC == 0 {
		t.Fatalf("expected StripesRecoveredFEC > 0, got %+v", h.Reassembly)
	}
	if h.Reassembly.ChannelShards[2] != 0 {
		t.Fatalf("channel 2 was blackholed, should have 0 shards, got %d", h.Reassembly.ChannelShards[2])
	}
	if h.Reassembly.ChannelShards[0] == 0 || h.Reassembly.ChannelShards[1] == 0 || h.Reassembly.ChannelShards[3] == 0 {
		t.Fatalf("expected traffic across channels 0, 1, 3: %+v", h.Reassembly.ChannelShards)
	}

	// Verify JSONL alert log was written with mode 0600.
	fi, err := os.Stat(logFile)
	if err != nil {
		t.Fatalf("stat alert log: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected log perm 0600, got %o", fi.Mode().Perm())
	}

	// Verify HTTP Management Dashboard + Quantum-Encrypted Alert Fetch & Ingest.
	srv := httptest.NewServer(dash.Handler())
	defer srv.Close()

	// 1. HTML UI loads.
	resp, err := srv.Client().Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /: status=%d", resp.StatusCode)
	}

	// 2. Unauthenticated API call rejected.
	resp, err = srv.Client().Get(srv.URL + "/api/v1/health")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer token, got %d", resp.StatusCode)
	}

	// 3. Quantum-encrypted alert retrieval via FetchEncryptedAlerts!
	fetched, err := FetchEncryptedAlerts(ctx, srv.URL, "secret-token-123", 10, srv.Client())
	if err != nil {
		t.Fatalf("FetchEncryptedAlerts: %v", err)
	}
	if len(fetched) != len(events) {
		t.Fatalf("FetchEncryptedAlerts got %d alerts, want %d", len(fetched), len(events))
	}

	// 4. Quantum-encrypted HTTP alert ingest via SendEncryptedAlertHTTP!
	if err := SendEncryptedAlertHTTP(ctx, srv.URL, "secret-token-123", pub, sigPriv, map[string]any{"rule": "pq.http.test"}, srv.Client()); err != nil {
		t.Fatalf("SendEncryptedAlertHTTP: %v", err)
	}
	fetched2, err := FetchEncryptedAlerts(ctx, srv.URL, "secret-token-123", 10, srv.Client())
	if err != nil {
		t.Fatalf("FetchEncryptedAlerts after ingest: %v", err)
	}
	if len(fetched2) != len(events)+1 {
		t.Fatalf("expected %d alerts after HTTP PQ ingest, got %d", len(events)+1, len(fetched2))
	}
	if !strings.Contains(string(fetched2[0].Payload), "pq.http.test") {
		t.Fatalf("newest alert mismatch: %s", string(fetched2[0].Payload))
	}
}

func TestUDPICMPAndDashboardToDashboardRelay(t *testing.T) {
	// Set up two dashboards: Dashboard 1 receives from agent over multi-channel
	// UDP-ICMP, decrypts, and relays to Dashboard 2 over multi-channel PQ-ICMP
	// encrypted with Dashboard 2's separate hybrid PQ key pair!
	priv1, pub1, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	priv2, pub2, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	recv1, err := OpenUDPICMP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer recv1.Close()

	recv2, err := OpenUDPICMP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer recv2.Close()

	relaySock, err := OpenUDPICMP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relaySock.Close()

	relaySender, err := NewSender(SenderOptions{
		Targets:   []string{recv2.Addr().String()},
		Recipient: pub2,
		Channels:  4,
		Transport: relaySock,
	})
	if err != nil {
		t.Fatal(err)
	}

	dash1, err := NewDashboard(DashboardOptions{
		PrivateKey: priv1,
		Transport:  recv1,
		Relay:      relaySender,
	})
	if err != nil {
		t.Fatal(err)
	}
	dash2, err := NewDashboard(DashboardOptions{
		PrivateKey: priv2,
		Transport:  recv2,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = dash1.ServeICMP(ctx) }()
	go func() { _ = dash2.ServeICMP(ctx) }()

	agentSock, err := OpenUDPICMP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer agentSock.Close()

	agentSender, err := NewSender(SenderOptions{
		Targets:   []string{recv1.Addr().String()},
		Recipient: pub1,
		Channels:  4,
		Transport: agentSock,
	})
	if err != nil {
		t.Fatal(err)
	}

	payload, _ := json.Marshal(map[string]any{
		"rule":     "c2.beacon.dns",
		"endpoint": "srv-east-01",
		"score":    95,
	})
	if _, err := agentSender.SendPayload(ctx, payload); err != nil {
		t.Fatalf("agent SendPayload: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if local := dash1.Alerts(5); len(local) == 1 && local[0].Relayed && len(dash2.Alerts(5)) == 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	a1 := dash1.Alerts(5)
	a2 := dash2.Alerts(5)
	if len(a1) != 1 || !a1[0].Relayed {
		t.Fatalf("expected 1 relayed alert on dashboard 1, got %+v", a1)
	}
	if len(a2) != 1 || !strings.Contains(string(a2[0].Payload), "c2.beacon.dns") {
		t.Fatalf("expected relayed alert on dashboard 2, got %+v", a2)
	}
}

type stalledAlertRelay struct {
	PacketTransport
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestHTTPSShardWindowsOverlap(t *testing.T) {
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	dash, err := NewDashboard(DashboardOptions{PrivateKey: priv, APIToken: "test-token"})
	if err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	laterStripe := make(chan struct{})
	handler := dash.Handler()
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		defer r.Body.Close()
		wire, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		_, _, _, payload, err := ParseICMPEcho(false, wire)
		if err != nil {
			return nil, err
		}
		p, err := UnmarshalPacket(payload)
		if err != nil {
			return nil, err
		}
		if p.StripeIndex == 0 && p.ShardIndex == 0 {
			select {
			case <-laterStripe:
			case <-r.Context().Done():
				return nil, r.Context().Err()
			}
		} else if p.StripeIndex == 1 {
			once.Do(func() { close(laterStripe) })
		}
		r.Body = io.NopCloser(bytes.NewReader(wire))
		r.RemoteAddr = "127.0.0.1:10000"
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, r)
		return response.Result(), nil
	})}
	transport := NewHTTPSFECTransport(HTTPSFECOptions{Client: client, APIToken: "test-token"})
	sender, err := NewSender(SenderOptions{
		Targets: []string{"https://dashboard.test"}, Recipient: pub, Transport: transport, MaxShardPayload: 256,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	payload := []byte(`{"rule":"telemetry-test"}`)
	sent, err := sender.SendPayload(ctx, payload)
	if err != nil || sent < 2*TotalShards {
		t.Fatalf("sent %d shards with error %v", sent, err)
	}
	if alerts := dash.Alerts(0); len(alerts) != 1 || !bytes.Equal(alerts[0].Payload, payload) {
		t.Fatalf("reassembled alerts: %+v", alerts)
	}
}

func (r *stalledAlertRelay) SendEcho(ctx context.Context, _ string, _, _ uint16, _ []byte) error {
	r.once.Do(func() { close(r.started) })
	select {
	case <-r.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestICMPStoresAlertsWhileRelayIsStalled(t *testing.T) {
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	transport := newLossyMemTransport(0)
	defer transport.Close()
	upstream := &stalledAlertRelay{started: make(chan struct{}), release: make(chan struct{})}
	relay, err := NewSender(SenderOptions{Targets: []string{"upstream"}, Recipient: pub, Transport: upstream})
	if err != nil {
		t.Fatal(err)
	}
	sender, err := NewSender(SenderOptions{Targets: []string{"local"}, Recipient: pub, Transport: transport})
	if err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(t.TempDir(), "alerts.jsonl")
	opts := DashboardOptions{PrivateKey: priv, Transport: transport, Relay: relay, LogPath: logPath, MaxAlerts: 4}
	dash, err := NewDashboard(opts)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	done := make(chan error, 1)
	go func() { done <- dash.ServeICMP(ctx) }()
	defer cancel()
	const count = alertQueueSize + 3
	for i := range count {
		if _, err := sender.Send(ctx, []map[string]any{{"alert": i}}); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			select {
			case <-upstream.started:
			case <-ctx.Done():
				t.Fatal("relay never started")
			}
		}
	}
	for ctx.Err() == nil && dash.Health().AlertsTotal < alertQueueSize+1 {
		time.Sleep(time.Millisecond)
	}
	alerts := dash.Alerts(0)
	if len(alerts) != opts.MaxAlerts || alerts[0].ID < alertQueueSize {
		t.Fatalf("local alerts stalled with the upstream: %+v", alerts)
	}
	close(upstream.release)
	for ctx.Err() == nil && dash.Health().RelayedTotal < count {
		time.Sleep(time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if health := dash.Health(); health.RelayErrors != 0 || health.RelayedTotal != count {
		t.Fatalf("relay counters after draining: %+v", health)
	}
	reloaded, err := NewDashboard(opts)
	if err != nil {
		t.Fatal(err)
	}
	for i, alert := range reloaded.Alerts(0) {
		if alert.ID != uint64(count-i) || !alert.Relayed {
			t.Fatalf("log reloaded an older alert in slot %d: id=%d", i, alert.ID)
		}
	}
	if reloaded.Health().AlertsBuffered != opts.MaxAlerts {
		t.Fatal("reloading the log lost buffered alerts")
	}
}
