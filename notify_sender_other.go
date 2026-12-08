//go:build !linux && !windows && !darwin

package main

import (
	"fmt"
	"runtime"

	"github.com/s-b-repo/cau/internal/dbusnotify"
)

type platformNotifier interface {
	notify(dbusnotify.Notification) (uint32, error)
	markupSupport() bool
	close()
}

func newPlatformNotifier() (platformNotifier, error) {
	return nil, fmt.Errorf("native notifications are not supported on %s", runtime.GOOS)
}
