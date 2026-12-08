//go:build darwin

package main

import (
	"context"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/s-b-repo/cau/internal/dbusnotify"
	"github.com/s-b-repo/cau/internal/nativecmd"
)

type platformNotifier interface {
	notify(dbusnotify.Notification) (uint32, error)
	markupSupport() bool
	close()
}

type darwinNotifier struct {
	seq atomic.Uint32
}

func newPlatformNotifier() (platformNotifier, error) {
	return &darwinNotifier{}, nil
}

func (*darwinNotifier) markupSupport() bool { return false }
func (*darwinNotifier) close()              {}

const macNotifyScript = "on run argv\ndisplay notification (item 2 of argv) with title (item 1 of argv)\nend run"

func (d *darwinNotifier) notify(n dbusnotify.Notification) (uint32, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second) // audit:ok bounded per-notification delivery timeout
	defer cancel()
	// Title and body are passed as positional argv items so attacker-controlled
	// file names can never break out into AppleScript syntax.
	_, _, err := nativecmd.Unix(ctx, "/usr/bin/osascript", "-e", macNotifyScript, "--", n.Summary, n.Body)
	if err != nil {
		return 0, fmt.Errorf("macOS notification failed: %w", err)
	}
	return d.seq.Add(1), nil
}
