// Package watch reports files as they appear, so a dropped implant is scanned
// when it lands rather than at the next scheduled pass.
package watch

import "errors"

// ErrUnsupported is returned where the kernel interface is not available. The
// caller falls back to its interval.
var ErrUnsupported = errors.New("watch: real-time file watching is unavailable on this build")

// DefaultMaxDirs bounds the watches placed. Past it a tree is reported as
// truncated rather than silently half-covered, since inotify watches are a
// limited per-user resource.
const DefaultMaxDirs = 8192

// Event is one change. Path is empty and Overflow true when the kernel dropped
// events: anything could have happened, so the consumer should rescan.
type Event struct {
	Path     string
	Overflow bool
	// Kind is what happened to the name. The zero value is "appeared": a
	// platform that cannot tell a rename from a creation reports that, and a
	// consumer that needs the distinction sees KindRenamed only where the
	// kernel actually named one.
	Kind Kind
}

// Kind is what happened to a watched name.
type Kind int

const (
	// KindAppeared is a name that exists now and did not before, by any
	// means (the zero value).
	KindAppeared Kind = iota
	// KindRenamed is a name that appeared because something moved to it: a
	// rename, a move, or a hard-link-style replace. Mass rename is the
	// ransomware signature — a whole data tree changing extension in one
	// pass — so the kind is preserved rather than flattened to "appeared".
	KindRenamed
	// KindSymlink is a symlink created inside a watched tree when the caller
	// opted into symlink target notifications (SetReportSymlinks). The watcher
	// never follows or walks the symlink itself; the consumer may resolve a
	// regular-file target with bounded depth for read-only scanning.
	KindSymlink
)
