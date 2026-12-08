//go:build windows

package harden

import (
	"syscall"
	"unsafe"
)

const (
	semFailCriticalErrors     = 0x0001
	semNoGPFaultErrorBox      = 0x0002
	mitigationStrictHandle    = 4
	mitigationExtensionPoints = 6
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
		return true, callErr
	}
	return true, nil
}

// LockPrivileges disables Windows extension-point DLL loading (AppInit_DLLs
// and global SetWindowsHookEx injections) for this process.
func LockPrivileges() (applied bool, err error) {
	flags := uint32(1)                                                                                                                    // DisableExtensionPoints
	ok, _, callErr := setMitigationPolicy.Call(uintptr(mitigationExtensionPoints), uintptr(unsafe.Pointer(&flags)), unsafe.Sizeof(flags)) // audit:ok synchronous Win32 mitigation policy call with fixed 4-byte flags struct
	if ok == 0 {
		return false, callErr
	}
	return true, nil
}

func supported() bool { return true }
