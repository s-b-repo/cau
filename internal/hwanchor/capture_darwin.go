//go:build darwin

package hwanchor

import (
	"context"
	"fmt"
	"time"

	"github.com/s-b-repo/cau/internal/nativecmd"
)

func captureNative(opts Options) (*Snapshot, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second) // audit:ok bounded hardware identity query
	defer cancel()
	ioregOut, _, err := nativecmd.Unix(ctx, "/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice")
	if err != nil {
		return nil, true, fmt.Errorf("hwanchor: macOS ioreg failed: %w", err)
	}
	hwPortsOut, _, _ := nativecmd.Unix(ctx, "/usr/sbin/networksetup", "-listallhardwareports")
	return parseMacHardware(string(ioregOut), string(hwPortsOut), opts.Now), true, nil
}
