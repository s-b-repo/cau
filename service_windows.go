package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"github.com/s-b-repo/cau/internal/report"
)

const (
	ownProcess                = 0x10
	serviceStopped            = 1
	serviceStarting           = 2
	serviceStopping           = 3
	serviceRunning            = 4
	controlStop               = 1
	controlInterrogate        = 4
	controlShutdown           = 5
	controlPreshutdown        = 0x0F
	acceptStop                = 1
	acceptShutdown            = 4
	acceptPreshutdown         = 0x100
	serviceSpecificErr        = 1066
	eventlogErrorType         = 0x0001
	eventlogWarningType       = 0x0002
	eventlogInfoType          = 0x0004
	svcReadControl            = 0x00020000
	svcBackupSemantics        = 0x02000000
	svcSEFileObject           = 1
	svcOwnerInfo              = 0x00000001
	svcDACLInfo               = 0x00000004
	svcACLSizeInfoClass       = 2
	svcAccessAllowedACE       = 0
	svcAccessAllowedObjectACE = 5
	svcObjectTypePresent      = 0x01
	svcInheritedObjTypePres   = 0x02
	svcInheritOnlyFlag        = 0x08
	svcUntrustedWrite         = 0x0002 | 0x0004 | 0x0010 | 0x0040 | 0x0100 | 0x00010000 | 0x00040000 | 0x00080000 | 0x40000000 | 0x10000000
)

var (
	serviceAPI                = syscall.NewLazyDLL("advapi32.dll")
	serviceKernel32           = syscall.NewLazyDLL("kernel32.dll")
	startServiceDispatcher    = serviceAPI.NewProc("StartServiceCtrlDispatcherW")
	registerServiceHandler    = serviceAPI.NewProc("RegisterServiceCtrlHandlerExW")
	setServiceStatus          = serviceAPI.NewProc("SetServiceStatus")
	registerEventSourceW      = serviceAPI.NewProc("RegisterEventSourceW")
	reportEventW              = serviceAPI.NewProc("ReportEventW")
	deregisterEventSource     = serviceAPI.NewProc("DeregisterEventSource")
	svcGetSecurityInfo        = serviceAPI.NewProc("GetSecurityInfo")
	svcGetACLInformation      = serviceAPI.NewProc("GetAclInformation")
	svcGetACE                 = serviceAPI.NewProc("GetAce")
	svcEqualSid               = serviceAPI.NewProc("EqualSid")
	svcConvertStringSidToSidW = serviceAPI.NewProc("ConvertStringSidToSidW")
	svcRtlMoveMemory          = serviceKernel32.NewProc("RtlMoveMemory")
	svcLocalFree              = serviceKernel32.NewProc("LocalFree")
)

type serviceStatus struct {
	serviceType, state, controls, win32Exit, serviceExit, checkpoint, waitHint uint32
}

type serviceTableEntry struct {
	name  *uint16
	start uintptr
}

type svcACLSizeInfo struct {
	aceCount, aceBytesInUse, aceBytesFree uint32
}

// defendService deliberately does NOT advertise SERVICE_ACCEPT_PAUSE_CONTINUE:
// pausing an EDR sensor creates a blind spot. Shutdown and preshutdown are
// accepted so Windows grants time for clean incident/audit flushing.
type defendService struct {
	mu          sync.Mutex
	handle      uintptr
	state       uint32
	stopPending bool
	stopClosed  bool
	stop        chan struct{}
}

func emitEventLog(eventType uint16, eventID uint32, msg string) {
	src, err := syscall.UTF16PtrFromString("CauDefend")
	if err != nil {
		return
	}
	h, _, _ := registerEventSourceW.Call(0, uintptr(unsafe.Pointer(src))) // audit:ok synchronous Win32 event source lookup
	if h == 0 {
		return
	}
	defer deregisterEventSource.Call(h)
	text, err := syscall.UTF16PtrFromString(msg)
	if err != nil {
		return
	}
	ptrs := [1]*uint16{text}
	reportEventW.Call(h, uintptr(eventType), 0, uintptr(eventID), 0, 1, 0, uintptr(unsafe.Pointer(&ptrs[0])), 0) // audit:ok synchronous Win32 event log write
	runtime.KeepAlive(ptrs)
}

func svcSID(sddl string) (uintptr, error) {
	p, err := syscall.UTF16PtrFromString(sddl)
	if err != nil {
		return 0, err
	}
	var sid uintptr
	ok, _, callErr := svcConvertStringSidToSidW.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&sid))) // audit:ok synchronous Win32 SDDL parse
	if ok == 0 || sid == 0 {
		return 0, fmt.Errorf("parse SID %s: %w", sddl, callErr)
	}
	return sid, nil
}

func svcSIDEqual(a, b uintptr) bool {
	if a == 0 || b == 0 {
		return false
	}
	ok, _, _ := svcEqualSid.Call(a, b) // audit:ok synchronous Win32 SID comparison
	return ok != 0
}

func verifyServiceLogDir(logDir string) error {
	clean := strings.ReplaceAll(filepath.Clean(logDir), "/", `\`)
	longDir := clean
	if !strings.HasPrefix(clean, `\\?\`) && !strings.HasPrefix(clean, `\\.\`) {
		if unc, ok := strings.CutPrefix(clean, `\\`); ok {
			longDir = `\\?\UNC\` + unc
		} else {
			longDir = `\\?\` + clean
		}
	}
	wide, err := syscall.UTF16PtrFromString(longDir)
	if err != nil {
		return err
	}
	handle, err := syscall.CreateFile(
		wide,
		svcReadControl,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil,
		syscall.OPEN_EXISTING,
		svcBackupSemantics|syscall.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return fmt.Errorf("inspect Windows service log directory: %w", err)
	}
	defer syscall.CloseHandle(handle)
	var attrs syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(handle, &attrs); err != nil {
		return fmt.Errorf("stat Windows service log directory: %w", err)
	}
	if attrs.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 || attrs.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return fmt.Errorf("Windows service log directory %s must be a real directory (not a symlink or reparse point)", logDir)
	}
	var owner, dacl, sd uintptr
	rc, _, _ := svcGetSecurityInfo.Call(
		uintptr(handle), svcSEFileObject, svcOwnerInfo|svcDACLInfo,
		uintptr(unsafe.Pointer(&owner)), 0, uintptr(unsafe.Pointer(&dacl)), 0, uintptr(unsafe.Pointer(&sd)), // audit:ok synchronous Win32 security descriptor query
	)
	if rc != 0 || sd == 0 {
		return fmt.Errorf("read Windows service log directory ACL failed (status %d)", rc)
	}
	defer svcLocalFree.Call(sd)

	systemSID, err := svcSID("S-1-5-18")
	if err != nil {
		return fmt.Errorf("Windows service log directory SID setup: %w", err)
	}
	adminSID, err := svcSID("S-1-5-32-544")
	if err != nil {
		svcLocalFree.Call(systemSID)
		return fmt.Errorf("Windows service log directory SID setup: %w", err)
	}
	defer func() {
		svcLocalFree.Call(systemSID)
		svcLocalFree.Call(adminSID)
	}()
	if dacl == 0 {
		return fmt.Errorf("Windows service log directory %s has a NULL DACL", logDir)
	}
	// Reject write/delete/ACL-modify rights granted to broad non-admin identities.
	badSpecs := []struct{ label, sddl string }{
		{"Everyone", "S-1-1-0"},
		{"Anonymous", "S-1-5-7"},
		{"Authenticated Users", "S-1-5-11"},
		{"Users", "S-1-5-32-545"},
		{"Guests", "S-1-5-32-546"},
	}
	bad := make([]struct {
		label string
		sid   uintptr
	}, 0, len(badSpecs))
	defer func() {
		for _, b := range bad {
			svcLocalFree.Call(b.sid)
		}
	}()
	for _, spec := range badSpecs {
		sid, serr := svcSID(spec.sddl)
		if serr != nil {
			return fmt.Errorf("Windows service log directory SID setup (%s): %w", spec.label, serr)
		}
		bad = append(bad, struct {
			label string
			sid   uintptr
		}{spec.label, sid})
	}
	var info svcACLSizeInfo
	ok, _, callErr := svcGetACLInformation.Call(dacl, uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info), svcACLSizeInfoClass) // audit:ok fixed-size ACL_SIZE_INFORMATION output
	if ok == 0 {
		return fmt.Errorf("inspect Windows service log directory DACL: %w", callErr)
	}
	var hdr [12]byte
	for i := uint32(0); i < info.aceCount; i++ {
		var acePtr uintptr
		ok, _, _ := svcGetACE.Call(dacl, uintptr(i), uintptr(unsafe.Pointer(&acePtr))) // audit:ok pointer inside live sd
		if ok == 0 || acePtr == 0 {
			continue
		}
		svcRtlMoveMemory.Call(uintptr(unsafe.Pointer(&hdr[0])), acePtr, 8) // audit:ok bounded 8-byte copy from live security descriptor
		runtime.KeepAlive(hdr)
		aceType := hdr[0]
		aceFlags := hdr[1]
		aceSize := binary.LittleEndian.Uint16(hdr[2:4])
		if aceFlags&svcInheritOnlyFlag != 0 || aceSize <= 8 {
			continue
		}
		var sidOff int
		switch aceType {
		case svcAccessAllowedACE:
			sidOff = 8
		case svcAccessAllowedObjectACE:
			if aceSize < 12 {
				continue
			}
			svcRtlMoveMemory.Call(uintptr(unsafe.Pointer(&hdr[0])), acePtr, 12) // audit:ok bounded 12-byte copy from live security descriptor
			runtime.KeepAlive(hdr)
			objFlags := binary.LittleEndian.Uint32(hdr[8:12])
			sidOff = 12
			if objFlags&svcObjectTypePresent != 0 {
				sidOff += 16
			}
			if objFlags&svcInheritedObjTypePres != 0 {
				sidOff += 16
			}
		default:
			continue
		}
		if int(aceSize) <= sidOff {
			continue
		}
		mask := binary.LittleEndian.Uint32(hdr[4:8])
		if mask&svcUntrustedWrite == 0 {
			continue
		}
		trustee := acePtr + uintptr(sidOff)
		for _, b := range bad {
			if svcSIDEqual(trustee, b.sid) {
				return fmt.Errorf("Windows service log directory %s grants write/delete/ACL access to %s (mask 0x%08x)", logDir, b.label, mask)
			}
		}
	}
	if !svcSIDEqual(owner, systemSID) && !svcSIDEqual(owner, adminSID) {
		return fmt.Errorf("Windows service log directory %s must be owned by SYSTEM or Administrators", logDir)
	}
	return nil
}

func runService(args []string) (int, bool) {
	if len(args) == 0 || args[0] != "--windows-service" {
		return 0, false
	}
	if len(args) < 2 || !filepath.IsAbs(args[1]) {
		return fail(os.Stderr, report.ExitUsage, "usage: cau --windows-service <absolute log directory> [defend flags]"), true
	}

	service := &defendService{stop: make(chan struct{})}
	name, _ := syscall.UTF16PtrFromString("CauDefend")
	handler := syscall.NewCallback(service.control)
	finished := make(chan int, 1)
	entry := syscall.NewCallback(func(_, _ uintptr) uintptr {
		handle, _, callErr := registerServiceHandler.Call(uintptr(unsafe.Pointer(name)), handler, 0) // audit:ok Win32 reads the terminated UTF-16 name during the call
		if handle == 0 {
			fmt.Fprintln(os.Stderr, "register Windows service control handler:", callErr)
			finished <- report.ExitRunFailed
			return 0
		}
		service.mu.Lock()
		service.handle = handle
		service.setState(serviceStarting, 0)
		service.mu.Unlock()
		emitEventLog(eventlogInfoType, 1000, "CauDefend service starting")
		code := service.defend(args[1], args[2:])
		if code == 0 {
			emitEventLog(eventlogInfoType, 1001, "CauDefend service stopped cleanly")
		} else {
			emitEventLog(eventlogErrorType, 1003, fmt.Sprintf("CauDefend service exited with code %d", code))
		}
		service.mu.Lock()
		service.setState(serviceStopped, code)
		service.mu.Unlock()
		finished <- code
		return 0
	})
	table := [2]serviceTableEntry{{name: name, start: entry}, {}}
	ok, _, err := startServiceDispatcher.Call(uintptr(unsafe.Pointer(&table[0]))) // audit:ok Win32 reads the terminated service table before returning
	runtime.KeepAlive(table)
	if ok == 0 {
		return fail(os.Stderr, report.ExitRunFailed, "connect Windows Service Control Manager: %v", err), true
	}
	// The SCM can return as soon as the callback advertises SERVICE_STOPPED.
	return <-finished, true
}

func (s *defendService) closeStopLocked() {
	if !s.stopClosed {
		s.stopClosed = true
		close(s.stop)
	}
}

func (s *defendService) defend(logDir string, args []string) (code int) {
	if err := verifyServiceLogDir(logDir); err != nil {
		fmt.Fprintln(os.Stderr, err)
		emitEventLog(eventlogErrorType, 1004, err.Error())
		return report.ExitRunFailed
	}
	root, err := os.OpenRoot(logDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "open Windows service log directory:", err)
		return report.ExitRunFailed
	}
	defer root.Close()
	status, err := openServiceLog(root, "defend.log")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return report.ExitRunFailed
	}
	defer func() {
		if err := status.Close(); err != nil {
			code = fail(os.Stderr, report.ExitRunFailed, "close Windows service diagnostics: %v", err)
		}
	}()
	incidents, err := openServiceLog(root, "incidents.jsonl")
	if err != nil {
		fmt.Fprintln(status, err)
		return report.ExitRunFailed
	}
	defer func() {
		if err := incidents.Close(); err != nil {
			code = fail(status, report.ExitRunFailed, "close Windows service incident log: %v", err)
		}
	}()
	args = append(append([]string(nil), args...), "--format=json")
	return runDefend(args, incidents, status, s.stop, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.state == serviceStarting {
			if s.stopPending {
				s.setState(serviceStopping, 0)
				s.closeStopLocked()
				return
			}
			s.setState(serviceRunning, 0)
		}
	})
}

func openServiceLog(root *os.Root, name string) (*os.File, error) {
	file, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY|os.O_APPEND, 0o600)
	if !errors.Is(err, fs.ErrExist) {
		return file, err
	}
	return root.OpenFile(name, os.O_WRONLY|os.O_APPEND, 0)
}

func (s *defendService) control(command, _, _, _ uintptr) uintptr {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch command {
	case controlStop, controlShutdown, controlPreshutdown:
		switch s.state {
		case serviceStarting:
			// Honor stop requests received during startup once runDefend calls ready().
			s.stopPending = true
			s.setState(serviceStopping, 0)
			s.closeStopLocked()
		case serviceRunning:
			s.setState(serviceStopping, 0)
			s.closeStopLocked()
		}
	case controlInterrogate:
		if s.state != 0 && s.state != serviceStopped {
			s.setState(s.state, 0)
		}
	}
	return 0
}

// The caller holds mu across the transition and the SCM notification.
func (s *defendService) setState(state uint32, code int) {
	s.state = state
	status := serviceStatus{serviceType: ownProcess, state: state}
	switch state {
	case serviceStarting, serviceStopping:
		status.checkpoint, status.waitHint = 1, 30000
	case serviceRunning:
		status.controls = acceptStop | acceptShutdown | acceptPreshutdown
	case serviceStopped:
		if code != 0 {
			status.win32Exit, status.serviceExit = serviceSpecificErr, uint32(code)
		}
	}
	setServiceStatus.Call(s.handle, uintptr(unsafe.Pointer(&status))) // audit:ok Win32 reads the complete fixed-size service status during the call
	runtime.KeepAlive(&status)
}
