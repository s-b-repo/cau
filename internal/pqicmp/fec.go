package pqicmp

import (
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"sync"
	"time"
)

// QUIC-inspired 4-packet Forward Error Correction (3 data shards + 1 XOR
// parity shard per stripe). If ANY 1 of the 4 packets in a stripe is dropped,
// delayed indefinitely, or corrupted in flight, the remaining 3 packets
// reconstruct the missing shard losslessly with zero retransmissions.
const (
	DataShards   = 3
	ParityShards = 1
	TotalShards  = DataShards + ParityShards // 4 packets per stripe

	// DefaultMaxShardPayload keeps every ICMP Echo frame well under the
	// standard 1500-byte Ethernet MTU so routers do not IP-fragment packets.
	DefaultMaxShardPayload = 960

	packetMagic     = "CAUQ"
	packetVersion   = 1
	packetHeaderLen = 36

	pktFlagParity = 1 << 0

	maxStripesPerMsg = 4096
	maxInFlightMsgs  = 256
	defaultReasmTTL  = 30 * time.Second
)

var (
	crc32cTable  = crc32.MakeTable(crc32.Castagnoli)
	ErrBadPacket = errors.New("pqicmp: malformed QUIC-FEC packet")
	ErrBadCRC    = errors.New("pqicmp: packet CRC-32C mismatch")
	ErrTooLarge  = errors.New("pqicmp: payload exceeds QUIC-FEC message bound")
)

// Packet is one QUIC-FEC framed shard carried inside an ICMP Echo payload.
type Packet struct {
	Version      uint8
	Flags        uint8
	ChannelID    uint16
	StreamID     uint64
	MessageID    uint32
	StripeIndex  uint16
	TotalStripes uint16
	ShardIndex   uint8
	TotalShards  uint8
	OrigLen      uint32
	Payload      []byte
}

// Marshal encodes a Packet with a Castagnoli CRC-32C integrity check over the
// header and payload so corrupted shards are rejected before FEC recovery.
//
// Wire layout (36-byte fixed header + shard bytes):
//
//	[0..4)   "CAUQ" magic
//	[4]      version (1)
//	[5]      flags (bit0 = parity shard)
//	[6..8)   channel_id (uint16)
//	[8..16)  stream_id (uint64 — QUIC-style connection/stream ID)
//	[16..20) message_id (uint32)
//	[20..22) stripe_index (uint16)
//	[22..24) total_stripes (uint16)
//	[24]     shard_index (0..2 data, 3 parity)
//	[25]     total_shards (4)
//	[26..30) orig_len (uint32 — exact unpadded message byte length)
//	[30..32) shard_len (uint16 — exact shard byte length)
//	[32..36) crc32c (uint32 — over [0..32) || Payload)
func (p *Packet) Marshal() []byte {
	buf := make([]byte, packetHeaderLen+len(p.Payload))
	copy(buf[0:4], packetMagic)
	buf[4] = packetVersion
	buf[5] = p.Flags
	binary.BigEndian.PutUint16(buf[6:8], p.ChannelID)
	binary.BigEndian.PutUint64(buf[8:16], p.StreamID)
	binary.BigEndian.PutUint32(buf[16:20], p.MessageID)
	binary.BigEndian.PutUint16(buf[20:22], p.StripeIndex)
	binary.BigEndian.PutUint16(buf[22:24], p.TotalStripes)
	buf[24] = p.ShardIndex
	buf[25] = p.TotalShards
	binary.BigEndian.PutUint32(buf[26:30], p.OrigLen)
	binary.BigEndian.PutUint16(buf[30:32], uint16(len(p.Payload)))
	copy(buf[packetHeaderLen:], p.Payload)

	binary.BigEndian.PutUint32(buf[32:36], shardChecksum(buf[:32], buf[packetHeaderLen:]))
	return buf
}

func shardChecksum(header, payload []byte) uint32 {
	return crc32.Update(crc32.Checksum(header, crc32cTable), crc32cTable, payload)
}

// UnmarshalPacket parses and CRC-verifies a framed QUIC-FEC shard.
func UnmarshalPacket(data []byte) (*Packet, error) {
	if len(data) < packetHeaderLen {
		return nil, ErrBadPacket
	}
	if string(data[0:4]) != packetMagic || data[4] != packetVersion {
		return nil, ErrBadPacket
	}
	shardLen := int(binary.BigEndian.Uint16(data[30:32]))
	if packetHeaderLen+shardLen > len(data) || shardLen == 0 {
		return nil, ErrBadPacket
	}
	payload := data[packetHeaderLen : packetHeaderLen+shardLen]
	wantCRC := binary.BigEndian.Uint32(data[32:36])
	if shardChecksum(data[:32], payload) != wantCRC {
		return nil, ErrBadCRC
	}

	p := &Packet{
		Version:      data[4],
		Flags:        data[5],
		ChannelID:    binary.BigEndian.Uint16(data[6:8]),
		StreamID:     binary.BigEndian.Uint64(data[8:16]),
		MessageID:    binary.BigEndian.Uint32(data[16:20]),
		StripeIndex:  binary.BigEndian.Uint16(data[20:22]),
		TotalStripes: binary.BigEndian.Uint16(data[22:24]),
		ShardIndex:   data[24],
		TotalShards:  data[25],
		OrigLen:      binary.BigEndian.Uint32(data[26:30]),
		Payload:      payload,
	}
	if !p.validShape() {
		return nil, ErrBadPacket
	}
	p.Payload = append([]byte(nil), payload...)
	return p, nil
}

func (p *Packet) validShape() bool {
	return p != nil && p.TotalShards == TotalShards && p.ShardIndex < TotalShards &&
		p.TotalStripes > 0 && p.TotalStripes <= maxStripesPerMsg &&
		p.StripeIndex < p.TotalStripes && p.OrigLen > 0 && p.OrigLen <= maxEnvelopeBytes &&
		len(p.Payload) > 0 && len(p.Payload) <= 65535
}

// EncodeStripes splits payload into 4-packet QUIC-FEC stripes (3 data shards +
// 1 XOR parity shard per stripe). ChannelIDs are assigned across channels
// round-robin by the caller or multi-channel sender.
func EncodeStripes(streamID uint64, msgID uint32, payload []byte, maxShardPayload int) ([]*Packet, error) {
	if len(payload) == 0 {
		return nil, ErrBadPacket
	}
	if len(payload) > maxEnvelopeBytes {
		return nil, ErrTooLarge
	}
	if maxShardPayload <= 0 {
		maxShardPayload = DefaultMaxShardPayload
	}
	stripeBytes := maxShardPayload * DataShards
	totalStripes := (len(payload) + stripeBytes - 1) / stripeBytes
	if totalStripes > maxStripesPerMsg {
		return nil, ErrTooLarge
	}

	packets := make([]*Packet, 0, totalStripes*TotalShards)
	for s := 0; s < totalStripes; s++ {
		start := s * stripeBytes
		end := min(start+stripeBytes, len(payload))
		chunk := payload[start:end]

		// Compute equal shard size for this stripe (at least 1 byte per shard).
		shardLen := (len(chunk) + DataShards - 1) / DataShards
		if shardLen < 1 {
			shardLen = 1
		}
		parity := make([]byte, shardLen)
		for i := 0; i < DataShards; i++ {
			sh := make([]byte, shardLen)
			cStart := i * shardLen
			if cStart < len(chunk) {
				cEnd := min(cStart+shardLen, len(chunk))
				copy(sh, chunk[cStart:cEnd])
			}
			subtle.XORBytes(parity, parity, sh)
			packets = append(packets, &Packet{
				Version:      packetVersion,
				StreamID:     streamID,
				MessageID:    msgID,
				StripeIndex:  uint16(s),
				TotalStripes: uint16(totalStripes),
				ShardIndex:   uint8(i),
				TotalShards:  TotalShards,
				OrigLen:      uint32(len(payload)),
				Payload:      sh,
			})
		}
		packets = append(packets, &Packet{
			Version:      packetVersion,
			Flags:        pktFlagParity,
			StreamID:     streamID,
			MessageID:    msgID,
			StripeIndex:  uint16(s),
			TotalStripes: uint16(totalStripes),
			ShardIndex:   DataShards,
			TotalShards:  TotalShards,
			OrigLen:      uint32(len(payload)),
			Payload:      parity,
		})
	}
	return packets, nil
}

// ReassemblyStats reports live FEC and multi-channel telemetry.
type ReassemblyStats struct {
	ShardsReceived      uint64            `json:"shards_received"`
	ShardsCorrupted     uint64            `json:"shards_corrupted"`
	ShardsDuplicate     uint64            `json:"shards_duplicate"`
	StripesCompleted    uint64            `json:"stripes_completed"`
	StripesRecoveredFEC uint64            `json:"stripes_recovered_fec"`
	MessagesDelivered   uint64            `json:"messages_delivered"`
	MessagesExpired     uint64            `json:"messages_expired"`
	InFlight            int               `json:"in_flight"`
	ChannelShards       map[uint16]uint64 `json:"channel_shards"`
}

type msgKey struct {
	streamID uint64
	msgID    uint32
}

type stripeState struct {
	shards    [TotalShards][]byte
	present   uint8
	shardLen  int
	done      bool
	recovered bool
	assembled []byte
}

type msgState struct {
	key          msgKey
	totalStripes int
	origLen      int
	stripes      []stripeState
	completed    int
	createdAt    time.Time
	lastSeen     time.Time
	delivered    bool
}

// Reassembler reconstructs messages from out-of-order, multi-channel 4-packet
// QUIC-FEC stripes. Any 1 missing shard out of 4 per stripe is recovered via XOR.
type Reassembler struct {
	mu       sync.Mutex
	ttl      time.Duration
	now      func() time.Time
	inFlight map[msgKey]*msgState
	doneSeen map[msgKey]time.Time
	stats    ReassemblyStats
}

// NewReassembler creates a bounded QUIC-FEC reassembler.
func NewReassembler(ttl time.Duration) *Reassembler {
	if ttl <= 0 {
		ttl = defaultReasmTTL
	}
	return &Reassembler{
		ttl:      ttl,
		now:      time.Now,
		inFlight: map[msgKey]*msgState{},
		doneSeen: map[msgKey]time.Time{},
		stats:    ReassemblyStats{ChannelShards: map[uint16]uint64{}},
	}
}

// FeedRaw decodes a raw framed QUIC-FEC packet and feeds it into the
// reassembler. When all stripes of a message have at least 3 of 4 shards,
// FeedRaw returns the complete reassembled envelope and complete=true.
func (r *Reassembler) FeedRaw(raw []byte) (streamID uint64, msgID uint32, payload []byte, recoveredByFEC bool, complete bool, err error) {
	pkt, err := UnmarshalPacket(raw)
	if err != nil {
		r.mu.Lock()
		r.stats.ShardsCorrupted++
		r.mu.Unlock()
		return 0, 0, nil, false, false, err
	}
	payload, recoveredByFEC, complete = r.Feed(pkt)
	return pkt.StreamID, pkt.MessageID, payload, recoveredByFEC, complete, nil
}

// Feed ingests one verified QUIC-FEC packet. Returns (payload, recoveredByFEC, true)
// once every stripe of the message is complete (using 3-of-4 XOR recovery if
// any stripe lost 1 packet).
func (r *Reassembler) Feed(p *Packet) (payload []byte, recoveredByFEC bool, complete bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !p.validShape() {
		r.stats.ShardsCorrupted++
		return nil, false, false
	}

	now := r.now()
	r.pruneLocked(now)

	r.stats.ShardsReceived++
	r.stats.ChannelShards[p.ChannelID]++

	k := msgKey{streamID: p.StreamID, msgID: p.MessageID}
	if _, already := r.doneSeen[k]; already {
		r.stats.ShardsDuplicate++
		return nil, false, false
	}

	ms := r.inFlight[k]
	if ms == nil {
		if len(r.inFlight) >= maxInFlightMsgs {
			r.evictOldestLocked()
		}
		ms = &msgState{
			key:          k,
			totalStripes: int(p.TotalStripes),
			origLen:      int(p.OrigLen),
			stripes:      make([]stripeState, int(p.TotalStripes)),
			createdAt:    now,
			lastSeen:     now,
		}
		r.inFlight[k] = ms
	}
	if ms.totalStripes != int(p.TotalStripes) || ms.origLen != int(p.OrigLen) {
		r.stats.ShardsCorrupted++
		return nil, false, false
	}
	ms.lastSeen = now

	st := &ms.stripes[p.StripeIndex]
	if st.done {
		r.stats.ShardsDuplicate++
		return nil, false, false
	}
	if st.shards[p.ShardIndex] != nil {
		r.stats.ShardsDuplicate++
		return nil, false, false
	}
	if st.shardLen == 0 {
		st.shardLen = len(p.Payload)
	} else if st.shardLen != len(p.Payload) {
		r.stats.ShardsCorrupted++
		return nil, false, false
	}

	st.shards[p.ShardIndex] = p.Payload
	st.present++

	if st.present >= DataShards {
		// Reconstruct missing data shard if parity was used!
		usedFEC := false
		if st.shards[0] == nil || st.shards[1] == nil || st.shards[2] == nil {
			missing := -1
			for i := 0; i < DataShards; i++ {
				if st.shards[i] == nil {
					missing = i
					break
				}
			}
			if missing >= 0 && st.shards[DataShards] != nil {
				rec := make([]byte, st.shardLen)
				copy(rec, st.shards[DataShards])
				for i := 0; i < DataShards; i++ {
					if i == missing {
						continue
					}
					subtle.XORBytes(rec, rec, st.shards[i])
				}
				st.shards[missing] = rec
				usedFEC = true
			}
		}
		if st.shards[0] != nil && st.shards[1] != nil && st.shards[2] != nil {
			buf := make([]byte, 0, st.shardLen*DataShards)
			buf = append(buf, st.shards[0]...)
			buf = append(buf, st.shards[1]...)
			buf = append(buf, st.shards[2]...)
			st.assembled = buf
			clear(st.shards[:])
			st.done = true
			st.recovered = usedFEC
			ms.completed++
			r.stats.StripesCompleted++
			if usedFEC {
				r.stats.StripesRecoveredFEC++
			}
		}
	}

	if ms.completed < ms.totalStripes {
		return nil, false, false
	}

	// All stripes complete: join and trim to exact OrigLen.
	out := make([]byte, ms.origLen) // audit:ok Feed bounds OrigLen through validShape before creating message state
	written := 0
	anyRecovered := false
	for i := range ms.stripes {
		if ms.stripes[i].recovered {
			anyRecovered = true
		}
		written += copy(out[written:], ms.stripes[i].assembled)
	}
	if written < ms.origLen {
		delete(r.inFlight, k)
		r.stats.ShardsCorrupted++
		return nil, false, false
	}
	delete(r.inFlight, k)
	r.doneSeen[k] = now
	r.stats.MessagesDelivered++
	return out, anyRecovered, true
}

// Stats returns a snapshot of the reassembler's live counters.
func (r *Reassembler) Stats() ReassemblyStats {
	r.mu.Lock()
	defer r.mu.Unlock()
	cp := r.stats
	cp.InFlight = len(r.inFlight)
	cp.ChannelShards = make(map[uint16]uint64, len(r.stats.ChannelShards))
	for k, v := range r.stats.ChannelShards {
		cp.ChannelShards[k] = v
	}
	return cp
}

func (r *Reassembler) pruneLocked(now time.Time) {
	for k, ms := range r.inFlight {
		if now.Sub(ms.lastSeen) > r.ttl {
			delete(r.inFlight, k)
			r.stats.MessagesExpired++
		}
	}
	for k, at := range r.doneSeen {
		if now.Sub(at) > r.ttl*2 {
			delete(r.doneSeen, k)
		}
	}
}

func (r *Reassembler) evictOldestLocked() {
	var oldestKey msgKey
	var oldest time.Time
	first := true
	for k, ms := range r.inFlight {
		if first || ms.lastSeen.Before(oldest) {
			oldestKey, oldest, first = k, ms.lastSeen, false
		}
	}
	if !first {
		delete(r.inFlight, oldestKey)
		r.stats.MessagesExpired++
	}
}

func formatStreamID(id uint64) string {
	return fmt.Sprintf("%016x", id)
}
