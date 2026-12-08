//go:build linux && !android

package main

import (
	"github.com/s-b-repo/cau/internal/dbusnotify"
)

type platformNotifier interface {
	notify(dbusnotify.Notification) (uint32, error)
	markupSupport() bool
	close()
}

func newPlatformNotifier() (platformNotifier, error) {
	return newBusSender()
}

func (b *busSender) markupSupport() bool { return b.markup }
