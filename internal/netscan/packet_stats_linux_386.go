//go:build linux && !android

package netscan

import (
	"runtime"
	"syscall"
	"unsafe"
)

func readPacketDrops(fd int) (uint32, error) {
	var output struct {
		stats  [2]uint32
		length uint32
	}
	output.length = uint32(unsafe.Sizeof(output.stats))
	var pin runtime.Pinner
	pin.Pin(&output)
	defer pin.Unpin()
	args := [...]uintptr{uintptr(fd), syscall.SOL_PACKET, syscall.PACKET_STATISTICS,
		uintptr(unsafe.Pointer(&output.stats)), uintptr(unsafe.Pointer(&output.length))} // audit:ok both outputs are pinned through socketcall
	const getsockopt = 15                                                                               // Linux socketcall(SYS_GETSOCKOPT, args)
	_, _, err := syscall.Syscall(syscall.SYS_SOCKETCALL, getsockopt, uintptr(unsafe.Pointer(&args)), 0) // audit:ok getsockopt consumes the five-word argument block synchronously
	if err != 0 {
		return 0, err
	}
	return output.stats[1], nil
}
