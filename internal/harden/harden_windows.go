//go:build windows

package harden

import (
	"errors"
	"syscall"
	"unsafe"
)

const (
	semFailCriticalErrors     = 0x0001
	semNoGPFaultErrorBox      = 0x0002
	mitigationStrictHandle    = 4
	mitigationExtensionPoints = 6
	mitigationImageLoad       = 10
	imageLoadNoRemote         = 0x01
	imageLoadNoLowMandatory   = 0x02
)

var (
	hardenKernel32      = syscall.NewLazyDLL("kernel32.dll")
	setErrorMode        = hardenKernel32.NewProc("SetErrorMode")
	setMitigationPolicy = hardenKernel32.NewProc("SetProcessMitigationPolicy")
)

// ProtectMemory suppresses Windows error-reporting crash dumps and enables
// strict handle checking on this process.
func ProtectMemory() (applied bool, err error) {
	setErrorMode.Call(uintptr(semFailCriticalErrors | semNoGPFaultErrorBox))                                                           // audit:ok synchronous Win32 bitmask call
	flags := uint32(1)                                                                                                                 // RaiseExceptionOnInvalidHandleReference
	ok, _, callErr := setMitigationPolicy.Call(uintptr(mitigationStrictHandle), uintptr(unsafe.Pointer(&flags)), unsafe.Sizeof(flags)) // audit:ok synchronous Win32 mitigation policy call with fixed 4-byte flags struct
	if ok == 0 {
		// A failed mitigation was not applied: say so (false, err) instead
		// of reporting hardening that is not in force. Call may return a
		// zero errno alongside a zero result.
		if callErr == nil || errors.Is(callErr, syscall.Errno(0)) {
			callErr = errors.New("SetProcessMitigationPolicy(ProcessStrictHandleCheck) failed")
		}
		return false, callErr
	}
	return true, nil
}

// LockPrivileges disables Windows extension-point DLL loading (AppInit_DLLs
// and global SetWindowsHookEx injections) and blocks remote/low-integrity image
// loads for this process.
func LockPrivileges() (applied bool, err error) {
	flags := uint32(1)                                                                                                                    // DisableExtensionPoints
	ok, _, callErr := setMitigationPolicy.Call(uintptr(mitigationExtensionPoints), uintptr(unsafe.Pointer(&flags)), unsafe.Sizeof(flags)) // audit:ok synchronous Win32 mitigation policy call with fixed 4-byte flags struct
	if ok == 0 {
		if callErr == nil || errors.Is(callErr, syscall.Errno(0)) {
			callErr = errors.New("SetProcessMitigationPolicy(ProcessExtensionPointDisable) failed")
		}
		return false, callErr
	}
	// Best-effort hardening: block DLL/EXE image loads from SMB/WebDAV shares
	// or low-integrity directories (supported on Windows 10+).
	imgFlags := uint32(imageLoadNoRemote | imageLoadNoLowMandatory)
	setMitigationPolicy.Call(uintptr(mitigationImageLoad), uintptr(unsafe.Pointer(&imgFlags)), unsafe.Sizeof(imgFlags)) // audit:ok synchronous Win32 mitigation policy call with fixed 4-byte flags struct
	return true, nil
}

func supported() bool { return true }
