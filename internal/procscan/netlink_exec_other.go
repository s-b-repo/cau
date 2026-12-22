//go:build !linux

package procscan

import "errors"

// ErrNetlinkUnavailable reports that the Linux process-exec netlink connector
// is unavailable on this platform.
var ErrNetlinkUnavailable = errors.New("procscan: netlink process connector unavailable")

// ExecNotification represents a real-time kernel execve() event.
type ExecNotification struct {
	PID         int32
	TGID        int32
	TimestampNS uint64
}

// NetlinkExecMonitor is unavailable on non-Linux platforms.
type NetlinkExecMonitor struct{}

// OpenNetlinkExecMonitor always returns ErrNetlinkUnavailable on non-Linux.
func OpenNetlinkExecMonitor(_ int) (*NetlinkExecMonitor, error) {
	return nil, ErrNetlinkUnavailable
}

// Events returns nil on non-Linux.
func (m *NetlinkExecMonitor) Events() <-chan ExecNotification { return nil }

// Dropped returns 0 on non-Linux.
func (m *NetlinkExecMonitor) Dropped() uint64 { return 0 }

// Close is a no-op on non-Linux.
func (m *NetlinkExecMonitor) Close() error { return nil }
