package pqicmp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
)

// SenderOptions configures a MultiChannelSender.
type SenderOptions struct {
	// Targets lists one or more management dashboard / relay endpoints.
	// When multiple targets are given, channels stripe across all of them.
	Targets []string
	// Recipient is the management dashboard's hybrid PQ public key.
	Recipient *PublicKey
	// Signer is an optional Ed25519 key authenticating the sending agent.
	Signer ed25519.PrivateKey
	// Channels is the number of parallel ICMP channels (default 4, max 16).
	Channels int
	// BaseICMPID is the base ICMP Echo Identifier (default DefaultBaseICMPID).
	BaseICMPID uint16
	// MaxShardPayload caps each ICMP Echo shard payload (default 960 bytes).
	MaxShardPayload int
	// Transport is the underlying PacketTransport (raw ICMP or UDP carrier).
	Transport PacketTransport
}

// MultiChannelSender seals alerts with hybrid post-quantum encryption
// (ML-KEM-1024 + X25519 + AES-256-GCM), encodes them into 4-packet QUIC-FEC
// stripes (3 data + 1 XOR parity), and transmits each stripe across multiple
// parallel ICMP channels. It implements forward.Sender.
type MultiChannelSender struct {
	targets         []string
	recipient       *PublicKey
	signer          ed25519.PrivateKey
	channels        int
	baseID          uint16
	maxShardPayload int
	transport       PacketTransport

	streamID uint64
	msgSeq   atomic.Uint32
	chanSeq  []atomic.Uint32
}

// NewSender builds a MultiChannelSender with validated defaults.
func NewSender(opts SenderOptions) (*MultiChannelSender, error) {
	if len(opts.Targets) == 0 {
		return nil, errors.New("pqicmp: at least one target is required")
	}
	if opts.Recipient == nil {
		return nil, ErrBadKey
	}
	if opts.Transport == nil {
		return nil, errors.New("pqicmp: transport is required")
	}
	ch := opts.Channels
	if ch <= 0 {
		ch = DefaultChannels
	}
	if ch > MaxChannels {
		ch = MaxChannels
	}
	baseID := opts.BaseICMPID
	if baseID == 0 {
		baseID = DefaultBaseICMPID
	}
	shardMax := opts.MaxShardPayload
	if shardMax <= 0 {
		shardMax = DefaultMaxShardPayload
	}
	var sidBuf [8]byte
	if _, err := rand.Read(sidBuf[:]); err != nil {
		return nil, fmt.Errorf("pqicmp: generate stream id: %w", err)
	}
	return &MultiChannelSender{
		targets:         append([]string(nil), opts.Targets...),
		recipient:       opts.Recipient,
		signer:          opts.Signer,
		channels:        ch,
		baseID:          baseID,
		maxShardPayload: shardMax,
		transport:       opts.Transport,
		streamID:        binary.BigEndian.Uint64(sidBuf[:]),
		chanSeq:         make([]atomic.Uint32, ch),
	}, nil
}

// SendPayload encrypts raw bytes with hybrid PQ crypto, FEC-encodes into
// 4-packet stripes, and transmits across all configured ICMP channels.
// A stripe succeeds as long as at least 3 of its 4 packets transmit cleanly
// (matching the 1-of-4 loss tolerance of the QUIC-FEC code).
func (s *MultiChannelSender) SendPayload(ctx context.Context, payload []byte) (sentShards int, err error) {
	msgID := s.msgSeq.Add(1)
	var aad [12]byte
	binary.BigEndian.PutUint64(aad[0:8], s.streamID)
	binary.BigEndian.PutUint32(aad[8:12], msgID)

	sealed, err := Seal(s.recipient, s.signer, aad[:], payload)
	if err != nil {
		return 0, err
	}
	packets, err := EncodeStripes(s.streamID, msgID, sealed, s.maxShardPayload)
	if err != nil {
		return 0, err
	}

	// Transmit each 4-packet stripe across multiple ICMP channels in parallel.
	for stripeStart := 0; stripeStart < len(packets); stripeStart += TotalShards {
		stripe := packets[stripeStart:min(stripeStart+TotalShards, len(packets))]
		var wg sync.WaitGroup
		var okCount atomic.Int32
		var lastErr error
		var errMu sync.Mutex

		for i, pkt := range stripe {
			chIdx := (stripeStart + i) % s.channels
			pkt.ChannelID = uint16(chIdx)
			target := s.targets[chIdx%len(s.targets)]
			icmpID := s.baseID + uint16(chIdx)
			seq := uint16(s.chanSeq[chIdx].Add(1))
			wire := pkt.Marshal()

			wg.Add(1)
			go func(dst string, id, sq uint16, body []byte) {
				defer wg.Done()
				if serr := s.transport.SendEcho(ctx, dst, id, sq, body); serr != nil {
					errMu.Lock()
					lastErr = serr
					errMu.Unlock()
					return
				}
				okCount.Add(1)
			}(target, icmpID, seq, wire)
		}
		wg.Wait()

		sent := int(okCount.Load())
		sentShards += sent
		// QUIC-FEC 3+1 guarantees recovery as long as >= 3 of 4 shards go out.
		if sent < DataShards {
			return sentShards, fmt.Errorf("pqicmp: stripe %d transmitted only %d/%d shards: %w",
				stripeStart/TotalShards, sent, len(stripe), lastErr)
		}
	}
	return sentShards, nil
}

// Send implements forward.Sender so cau defend streams batches of OCSF
// incident maps directly over multi-channel quantum-encrypted ICMP.
func (s *MultiChannelSender) Send(ctx context.Context, events []map[string]any) (int, error) {
	if len(events) == 0 {
		return 0, nil
	}
	delivered := 0
	for _, ev := range events {
		raw, err := json.Marshal(ev)
		if err != nil {
			return delivered, fmt.Errorf("pqicmp: marshal event: %w", err)
		}
		if _, err := s.SendPayload(ctx, raw); err != nil {
			return delivered, err
		}
		delivered++
	}
	return delivered, nil
}

// Close closes the underlying transport.
func (s *MultiChannelSender) Close() error {
	if s.transport != nil {
		return s.transport.Close()
	}
	return nil
}
