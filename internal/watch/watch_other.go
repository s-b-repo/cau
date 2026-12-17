//go:build !linux && !windows && (!darwin || !cgo)

package watch

// Watcher is unavailable on this platform.
type Watcher struct{}

// New reports that watching is unsupported here.
func New([]string, int) (*Watcher, error) { return nil, ErrUnsupported }

// Run does nothing.
func (*Watcher) Run(func(Event)) error { return ErrUnsupported }

// Close does nothing.
func (*Watcher) Close() error { return nil }

// Truncated is always false.
func (*Watcher) Truncated() bool { return false }

// Dirs is always zero.
func (*Watcher) Dirs() int { return 0 }

// Lost is always zero: nothing is watched to lose.
func (*Watcher) Lost() int { return 0 }

// Heal never re-watches anything.
func (*Watcher) Heal(func(Event)) []string { return nil }

// AddRoot does nothing when watching is unsupported.
func (*Watcher) AddRoot(string, int, func(string)) (int, bool) { return 0, false }

// RemoveRoot does nothing when watching is unsupported.
func (*Watcher) RemoveRoot(string) {}

// SetReportSymlinks does nothing when watching is unsupported.
func (*Watcher) SetReportSymlinks(bool) {}
