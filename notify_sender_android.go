//go:build android

package main

import (
	"context"
	"fmt"
	"os"
	"strconv"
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

type androidNotifier struct {
	seq atomic.Uint32
}

func newPlatformNotifier() (platformNotifier, error) {
	return &androidNotifier{}, nil
}

func (*androidNotifier) markupSupport() bool { return false }
func (*androidNotifier) close()              {}

const termuxNotifyBin = "/data/data/com.termux/files/usr/bin/termux-notification"

func (a *androidNotifier) notify(n dbusnotify.Notification) (uint32, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second) // audit:ok bounded per-notification delivery timeout
	defer cancel()
	id := a.seq.Add(1)
	tag := "cau-" + strconv.FormatUint(uint64(id), 10)
	if _, _, err := nativecmd.Unix(ctx, "/system/bin/cmd", "notification", "post", "-t", n.Summary, tag, n.Body); err == nil {
		return id, nil
	}
	if _, err := os.Stat(termuxNotifyBin); err == nil {
		if _, _, err := nativecmd.Unix(ctx, termuxNotifyBin, "--id", tag, "--title", n.Summary, "--content", n.Body); err == nil {
			return id, nil
		}
	}
	return 0, fmt.Errorf("Android notification failed (requires adb shell/root for cmd notification, or Termux:API termux-notification)")
}
