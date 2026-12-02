package netscan

import (
	"context"
	"runtime"
	"sync"
	"time"
)

const DefaultPacketWindow = 6 * time.Second

// PacketStatus describes packet visibility separately from the socket snapshot.
type PacketStatus struct {
	Interface   string `json:"interface"`
	Backend     string `json:"backend,omitempty"`
	State       string `json:"state"`
	Observed    uint64 `json:"observed"`
	KernelDrops uint64 `json:"kernel_drops"`
	StateDrops  uint64 `json:"state_drops"`
	AlertDrops  uint64 `json:"alert_drops"`
	Fallback    string `json:"fallback,omitempty"`
	Error       string `json:"error,omitempty"`
}

// PacketSensor collects TCP and ICMP metadata in the current Linux network
// namespace. A nil sensor represents an explicitly disabled packet layer.
type PacketSensor struct {
	mu        sync.Mutex
	status    PacketStatus
	analytics packetAnalytics
	inode     string
	cancel    context.CancelFunc
	done      chan struct{}
}

// OpenPacketSensor enables packet capture by default on Linux with live roots.
// An explicit interface always requests the layer; failures remain visible in
// the status and socket collection continues.
func OpenPacketSensor(ctx context.Context, name, procRoot, etcRoot string) *PacketSensor {
	if name == "off" || name == "" && (runtime.GOOS != "linux" ||
		procRoot != "" && procRoot != "/proc" || etcRoot != "" && etcRoot != "/etc") {
		return nil
	}
	if name == "" {
		name = "any"
	}
	ctx, cancel := context.WithCancel(ctx)
	s := &PacketSensor{status: PacketStatus{Interface: name, State: "unavailable"}, cancel: cancel, done: make(chan struct{})}
	if runtime.GOOS != "linux" {
		s.status.State = "unsupported"
		s.status.Error = "packet capture requires Linux AF_PACKET"
		close(s.done)
		return s
	}
	s.start(ctx, name)
	return s
}

// Wait gives a one-shot scan a period of packet visibility.
func (s *PacketSensor) Wait(ctx context.Context, window time.Duration) {
	if s == nil {
		return
	}
	timer := time.NewTimer(window)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
	case <-s.done:
	}
}

func (s *PacketSensor) Close() {
	if s != nil {
		s.cancel()
		<-s.done
	}
}

func (s *PacketSensor) Status() PacketStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.statusLocked()
}

func (s *PacketSensor) collect() (PacketStatus, []Finding) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.analytics.alerts
	s.analytics.alerts = nil
	return s.statusLocked(), out
}

func (s *PacketSensor) statusLocked() PacketStatus {
	status := s.status
	status.StateDrops, status.AlertDrops = s.analytics.stateDrops, s.analytics.alertDrops
	if status.State == "active" && (status.KernelDrops != 0 || status.StateDrops != 0 || status.AlertDrops != 0 || status.Error != "") {
		status.State = "partial"
	}
	return status
}
