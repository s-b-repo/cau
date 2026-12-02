//go:build linux && !android && (amd64 || arm64)

package netscan

import (
	"encoding/binary"
	"fmt"
	"runtime"
	"sync/atomic"
	"syscall"
	"unsafe"
)

// Linux UAPI: include/uapi/linux/io_uring.h. The syscall numbers and
// poll-events layout below are shared by linux/amd64 and linux/arm64.
const (
	sysUringSetup    = 425
	sysUringEnter    = 426
	sysUringRegister = 427

	uringSetupDisabled        = 1 << 6
	uringFeatExtendedArg      = 1 << 8
	uringEnterGetEvents       = 1
	uringEnterExtendedArg     = 1 << 3
	uringRegisterRestrictions = 11
	uringRegisterEnable       = 12
	uringRestrictionSQEOp     = 1
	uringOpPollAdd            = 6

	uringOffsetCQ    = 0x8000000
	uringOffsetSQEs  = 0x10000000
	uringSQESize     = 64
	uringCQESize     = 16
	uringPollIn      = 0x0001
	uringPollFailure = 0x0038 // POLLERR, POLLHUP or POLLNVAL
)

type uringSQOffsets struct {
	head, tail, mask, entries, flags, dropped, array, reserved uint32
	userAddress                                                uint64
}

type uringCQOffsets struct {
	head, tail, mask, entries, overflow, cqes, flags, reserved uint32
	userAddress                                                uint64
}

type uringParams struct {
	sqEntries, cqEntries, flags, threadCPU, idle, features, workqueue uint32
	reserved                                                          [3]uint32
	sq                                                                uringSQOffsets
	cq                                                                uringCQOffsets
}

type uringRestriction struct {
	opcode    uint16
	sqeOp     uint8
	reserved  uint8
	reserved2 [3]uint32
}

type uringWaitArgs struct {
	sigmask     uint64
	sigmaskSize uint32
	padding     uint32
	timeout     uint64
}

type packetUring struct {
	fd, socket   int
	sq, cq, sqes []byte
	params       uringParams
	timeout      syscall.Timespec
	pending      bool
}

func openPacketUring(socket int) (packetWaiter, error) {
	params := uringParams{flags: uringSetupDisabled}
	fd, _, errno := syscall.Syscall(sysUringSetup, 2, uintptr(unsafe.Pointer(&params)), 0) // audit:ok synchronous setup writes the fixed Linux io_uring_params layout
	if errno != 0 {
		return nil, fmt.Errorf("io_uring setup: %w", errno)
	}
	r := &packetUring{fd: int(fd), socket: socket, params: params, timeout: syscall.Timespec{Nsec: 200_000_000}}
	if err := r.initialize(); err != nil {
		r.close()
		return nil, err
	}
	return r, nil
}

func (r *packetUring) initialize() error {
	p := r.params
	if p.features&uringFeatExtendedArg == 0 {
		return fmt.Errorf("io_uring lacks timed completion waits")
	}
	// Open the ring disabled and allow only POLL_ADD, with no SQE flags.
	// Failure to install the restriction leaves the epoll path available.
	onlyPoll := uringRestriction{opcode: uringRestrictionSQEOp, sqeOp: uringOpPollAdd}
	_, _, errno := syscall.Syscall6(sysUringRegister, uintptr(r.fd), uringRegisterRestrictions,
		uintptr(unsafe.Pointer(&onlyPoll)), 1, 0, 0) // audit:ok the synchronous call receives one fixed-size restriction record
	if errno != 0 {
		return fmt.Errorf("restricting io_uring to packet polling: %w", errno)
	}
	_, _, errno = syscall.Syscall6(sysUringRegister, uintptr(r.fd), uringRegisterEnable, 0, 0, 0, 0)
	if errno != 0 {
		return fmt.Errorf("enabling restricted io_uring: %w", errno)
	}
	mapRegion := func(offset int64, length uint32) ([]byte, error) {
		return syscall.Mmap(r.fd, offset, int(length), syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
	}
	var err error
	r.sq, err = mapRegion(0, p.sq.array+4*p.sqEntries)
	if err == nil {
		r.cq, err = mapRegion(uringOffsetCQ, p.cq.cqes+uringCQESize*p.cqEntries)
	}
	if err == nil {
		r.sqes, err = mapRegion(uringOffsetSQEs, uringSQESize*p.sqEntries)
	}
	if err != nil {
		return fmt.Errorf("mapping io_uring queues: %w", err)
	}
	return nil
}

func (r *packetUring) wait() (bool, error) {
	if !r.pending {
		p := r.params.sq
		tail := atomic.LoadUint32(uringWord(r.sq, p.tail))
		index := tail & *uringWord(r.sq, p.mask)
		offset := index * uringSQESize
		sqe := r.sqes[offset : offset+uringSQESize]
		clear(sqe)
		sqe[0] = uringOpPollAdd
		binary.NativeEndian.PutUint32(sqe[4:8], uint32(r.socket))
		binary.NativeEndian.PutUint32(sqe[28:32], uringPollIn)
		*uringWord(r.sq, p.array+4*index) = index
		atomic.StoreUint32(uringWord(r.sq, p.tail), tail+1)
		n, _, errno := syscall.Syscall6(sysUringEnter, uintptr(r.fd), 1, 0, 0, 0, 0)
		if errno != 0 {
			return false, fmt.Errorf("submitting io_uring poll: %w", errno)
		}
		if n != 1 {
			return false, fmt.Errorf("io_uring submitted %d of 1 packet polls", n)
		}
		r.pending = true
	}
	p := r.params.cq
	head := atomic.LoadUint32(uringWord(r.cq, p.head))
	if head == atomic.LoadUint32(uringWord(r.cq, p.tail)) {
		args := uringWaitArgs{timeout: uint64(uintptr(unsafe.Pointer(&r.timeout)))} // audit:ok the ring owns the timeout until KeepAlive after the synchronous wait
		_, _, errno := syscall.Syscall6(sysUringEnter, uintptr(r.fd), 0, 1,
			uringEnterGetEvents|uringEnterExtendedArg, uintptr(unsafe.Pointer(&args)), unsafe.Sizeof(args)) // audit:ok synchronous wait receives the exact argument size
		runtime.KeepAlive(r)
		switch errno {
		case 0:
		case syscall.ETIME, syscall.EINTR, syscall.EAGAIN:
			return false, nil
		default:
			return false, fmt.Errorf("waiting for io_uring poll: %w", errno)
		}
		if head == atomic.LoadUint32(uringWord(r.cq, p.tail)) {
			return false, nil
		}
	}
	index := head & *uringWord(r.cq, p.mask)
	result := int32(*uringWord(r.cq, p.cqes+index*uringCQESize+8))
	atomic.StoreUint32(uringWord(r.cq, p.head), head+1)
	r.pending = false
	if result < 0 {
		return false, fmt.Errorf("io_uring packet poll: %w", syscall.Errno(-result))
	}
	if result&uringPollIn == 0 && result&uringPollFailure != 0 {
		return false, fmt.Errorf("io_uring packet socket returned poll flags %#x", result)
	}
	return result&uringPollIn != 0, nil
}

func uringWord(region []byte, offset uint32) *uint32 {
	start := int(offset)
	word := region[start : start+4]
	return (*uint32)(unsafe.Pointer(&word[0])) // audit:ok the mapping and kernel word offsets are aligned, and the slice checks all four bytes
}

func (r *packetUring) close() {
	_ = syscall.Close(r.fd)
	for _, region := range [][]byte{r.sqes, r.cq, r.sq} {
		if region != nil {
			_ = syscall.Munmap(region)
		}
	}
}
