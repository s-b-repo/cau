//go:build linux && !android

package netscan

import (
	"errors"
	"runtime"
	"syscall"
	"testing"
)

func TestPacketWaitBackends(t *testing.T) {
	for _, backend := range []string{"epoll", "io_uring"} {
		t.Run(backend, func(t *testing.T) {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer syscall.Close(pair[0])
			defer syscall.Close(pair[1])

			var waiter packetWaiter
			if backend == "epoll" {
				waiter, err = openPacketEpoll(pair[0])
			} else {
				if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
					t.Skip("the io_uring backend is unavailable on this architecture")
				}
				waiter, err = openPacketUring(pair[0])
				if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) ||
					errors.Is(err, syscall.ENOSYS) || errors.Is(err, syscall.EINVAL) {
					t.Skipf("kernel or sandbox denied io_uring: %v", err)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			defer waiter.close()
			if ready, err := waiter.wait(); ready || err != nil {
				t.Fatalf("idle wait = %v, %v", ready, err)
			}
			if _, err := syscall.Write(pair[1], []byte{1}); err != nil {
				t.Fatal(err)
			}
			for range 3 {
				if ready, err := waiter.wait(); ready || err != nil {
					if !ready || err != nil {
						t.Fatalf("readable wait = %v, %v", ready, err)
					}
					return
				}
			}
			t.Fatal("no completion for a readable socket")
		})
	}
}

func TestPacketFilterEnforcesCapturePrefix(t *testing.T) {
	pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(pair[0])
	defer syscall.Close(pair[1])

	if err := syscall.AttachLsf(pair[0], packetSocketFilter); err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			t.Skipf("sandbox denied socket filter setup: %v", err)
		}
		t.Fatal(err)
	}
	waiter, err := openPacketEpoll(pair[0])
	if err != nil {
		t.Fatal(err)
	}
	defer waiter.close()
	frame := make([]byte, 2*capturePrefixLimit)
	frame[12], frame[13] = 0x08, 0x00
	frame[23] = ipUDP
	if _, err := syscall.Write(pair[1], frame); err != nil {
		t.Fatal(err)
	}
	if ready, err := waiter.wait(); ready || err != nil {
		t.Fatalf("unquoted IPv4 UDP passed the capture filter: %v, %v", ready, err)
	}
	frame[23] = ipTCP
	if _, err := syscall.Write(pair[1], frame); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		ready, err := waiter.wait()
		if err != nil {
			t.Fatal(err)
		}
		if !ready {
			continue
		}
		if n, _, err := syscall.Recvfrom(pair[0], frame, syscall.MSG_DONTWAIT); n != capturePrefixLimit || err != nil {
			t.Fatalf("filtered packet size = %d, want %d: %v", n, capturePrefixLimit, err)
		}
		return
	}
	t.Fatal("TCP frame did not reach the capture socket")
}
