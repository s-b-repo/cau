//go:build !linux || android

package netscan

import "context"

func (s *PacketSensor) start(_ context.Context, _ string) {
	s.status.State = "unsupported"
	s.status.Error = "packet capture requires Linux AF_PACKET"
	close(s.done)
}
