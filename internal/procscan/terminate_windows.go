package procscan

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

const (
	processSuspendResume           = 0x0800
	processQueryLimitedInformation = 0x1000
)

var (
	processKernel     = syscall.NewLazyDLL("kernel32.dll")
	processNTDLL      = syscall.NewLazyDLL("ntdll.dll")
	queryProcessImage = processKernel.NewProc("QueryFullProcessImageNameW")
	windowsDirectory  = processKernel.NewProc("GetSystemWindowsDirectoryW")
	ntSuspendProcess  = processNTDLL.NewProc("NtSuspendProcess")
)

func openVerifiedWindowsProcess(process Process, access uint32) (syscall.Handle, error) {
	if process.PID <= 4 || uint64(process.PID) > uint64(^uint32(0)) || process.nativeCreated == 0 || !filepath.IsAbs(process.Exe) {
		return 0, errors.New("process identity or image was unavailable during collection")
	}
	handle, err := syscall.OpenProcess(access|processQueryLimitedInformation, false, uint32(process.PID))
	if err != nil {
		return 0, fmt.Errorf("open process for response: %w", err)
	}

	var created, exited, kernel, user syscall.Filetime
	if err := syscall.GetProcessTimes(handle, &created, &exited, &kernel, &user); err != nil {
		syscall.CloseHandle(handle)
		return 0, fmt.Errorf("read process creation time: %w", err)
	}
	ticks := uint64(created.HighDateTime)<<32 | uint64(created.LowDateTime)
	// WMI reports the creation time with microsecond precision, while
	// GetProcessTimes uses units of 100 ns.
	if ticks/10 != process.nativeCreated/10 {
		syscall.CloseHandle(handle)
		return 0, errors.New("process creation time changed since the scan")
	}
	var image [32768]uint16
	length := uint32(len(image))
	ok, _, err := queryProcessImage.Call(uintptr(handle), 0, uintptr(unsafe.Pointer(&image[0])), uintptr(unsafe.Pointer(&length))) // audit:ok synchronous Win32 call with a UTF-16 array and its character count
	if ok == 0 || length == 0 || length >= uint32(len(image)) {
		syscall.CloseHandle(handle)
		return 0, fmt.Errorf("read image from the process handle: %w", err)
	}
	actual := filepath.Clean(syscall.UTF16ToString(image[:length]))
	if !strings.EqualFold(actual, filepath.Clean(process.Exe)) {
		syscall.CloseHandle(handle)
		return 0, errors.New("process image changed since the scan")
	}
	var root [32768]uint16
	n, _, err := windowsDirectory.Call(uintptr(unsafe.Pointer(&root[0])), uintptr(len(root))) // audit:ok synchronous Win32 call with a UTF-16 array and its character count
	if n == 0 || n >= uintptr(len(root)) {
		syscall.CloseHandle(handle)
		return 0, fmt.Errorf("locate protected Windows directory: %w", err)
	}
	system, err := filepath.EvalSymlinks(syscall.UTF16ToString(root[:n]))
	if err != nil {
		syscall.CloseHandle(handle)
		return 0, errors.New("could not resolve the protected Windows directory")
	}
	resolved, err := filepath.EvalSymlinks(actual)
	if err != nil {
		syscall.CloseHandle(handle)
		return 0, errors.New("could not resolve the process image")
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.Mode().IsRegular() {
		syscall.CloseHandle(handle)
		return 0, errors.New("the process image is not a readable regular file")
	}
	relative, err := filepath.Rel(system, resolved)
	if err == nil && filepath.IsLocal(relative) && windowsProtectedImage(relative) {
		syscall.CloseHandle(handle)
		return 0, errors.New("process image is a protected part of Windows")
	}
	return handle, nil
}

func terminateDesktop(process Process) error {
	handle, err := openVerifiedWindowsProcess(process, syscall.PROCESS_TERMINATE)
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(handle)
	return syscall.TerminateProcess(handle, 1)
}

func suspendDesktop(process Process) error {
	handle, err := openVerifiedWindowsProcess(process, processSuspendResume)
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(handle)
	status, _, _ := ntSuspendProcess.Call(uintptr(handle)) // audit:ok synchronous Win32 NT call on verified process handle
	if status != 0 {
		return fmt.Errorf("Windows could not suspend process: NTSTATUS 0x%08x", uint32(status))
	}
	return nil
}
