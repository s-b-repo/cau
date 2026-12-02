//go:build linux && !android && !386

package netscan

import (
	"syscall"
	"unsafe"
)

func readPacketDrops(fd int) (uint32, error) {
	var stats [2]uint32 // Linux struct tpacket_stats: tp_packets, tp_drops
	length := uint32(unsafe.Sizeof(stats))
	_, _, err := syscall.Syscall6(syscall.SYS_GETSOCKOPT, uintptr(fd), syscall.SOL_PACKET,
		syscall.PACKET_STATISTICS, uintptr(unsafe.Pointer(&stats)), uintptr(unsafe.Pointer(&length)), 0) // audit:ok the synchronous call gets an eight-byte output buffer and its length
	if err != 0 {
		return 0, err
	}
	return stats[1], nil
}
