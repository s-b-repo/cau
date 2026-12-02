//go:build linux && !android && !amd64 && !arm64

package netscan

import "errors"

func openPacketUring(_ int) (packetWaiter, error) {
	return nil, errors.New("io_uring packet polling is unavailable on this architecture")
}
