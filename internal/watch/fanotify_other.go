//go:build !linux || android

package watch

import "time"

// ExecVerdict is the kernel permission decision returned to fanotify.
type ExecVerdict uint32

const (
	ExecAllow ExecVerdict = 1
	ExecDeny  ExecVerdict = 2
)

// ExecEvent describes one pre-execution permission request.
type ExecEvent struct {
	PID  int32
	Path string
	FD   int32
	Mask uint64
}

// ExecDecisionFunc evaluates an intercepted binary before execution.
type ExecDecisionFunc func(ExecEvent) ExecVerdict

// ExecGuard is unavailable on non-Linux platforms; callers fall back cleanly.
type ExecGuard struct{}

// OpenExecGuard always returns ErrUnsupported on non-Linux builds.
func OpenExecGuard(_ []string, _ time.Duration, _ ExecDecisionFunc) (*ExecGuard, error) {
	return nil, ErrUnsupported
}

// Stats returns zeros on unsupported builds.
func (g *ExecGuard) Stats() (uint64, uint64, uint64) { return 0, 0, 0 }

// Close is a no-op on unsupported builds.
func (g *ExecGuard) Close() error { return nil }
