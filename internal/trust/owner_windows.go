//go:build windows

package trust

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

const (
	seFileObject               = 1
	ownerSecurityInformation   = 0x00000001
	daclSecurityInformation    = 0x00000004
	readControl                = 0x00020000
	fileFlagBackupSemantics    = 0x02000000
	aclSizeInformationClass    = 2
	accessAllowedACEType       = 0
	accessAllowedObjectACEType = 5
	inheritOnlyACEFlag         = 0x08
	aceObjectTypePresent       = 0x01
	aceInheritedObjectTypePres = 0x02
	tokenUserClass             = 1
	windowsUntrustedWriteMask  = 0x0002 | 0x0004 | 0x0010 | 0x0040 | 0x0100 | 0x00010000 | 0x00040000 | 0x00080000 | 0x40000000 | 0x10000000
)

var (
	trustAdvapi32              = syscall.NewLazyDLL("advapi32.dll")
	trustKernel32              = syscall.NewLazyDLL("kernel32.dll")
	procGetSecurityInfo        = trustAdvapi32.NewProc("GetSecurityInfo")
	procGetACLInformation      = trustAdvapi32.NewProc("GetAclInformation")
	procGetACE                 = trustAdvapi32.NewProc("GetAce")
	procEqualSid               = trustAdvapi32.NewProc("EqualSid")
	procConvertStringSidToSidW = trustAdvapi32.NewProc("ConvertStringSidToSidW")
	procRtlMoveMemory          = trustKernel32.NewProc("RtlMoveMemory")
	procLocalFree              = trustKernel32.NewProc("LocalFree")
)

type aclSizeInfo struct {
	aceCount      uint32
	aceBytesInUse uint32
	aceBytesFree  uint32
}

type namedSID struct {
	label string
	sddl  string
	ptr   uintptr
}

func windowsLongPath(name string) (*uint16, error) {
	if abs, err := filepath.Abs(name); err == nil {
		name = abs
	}
	name = strings.ReplaceAll(name, "/", `\`)
	if !strings.HasPrefix(name, `\\?\`) && !strings.HasPrefix(name, `\\.\`) {
		if unc, ok := strings.CutPrefix(name, `\\`); ok {
			name = `\\?\UNC\` + unc
		} else {
			name = `\\?\` + name
		}
	}
	return syscall.UTF16PtrFromString(name)
}

func stringToSID(sddl string) (uintptr, error) {
	p, err := syscall.UTF16PtrFromString(sddl)
	if err != nil {
		return 0, err
	}
	var sid uintptr
	ok, _, callErr := procConvertStringSidToSidW.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&sid))) // audit:ok Win32 parses NUL-terminated SDDL string into LocalAlloc SID
	if ok == 0 || sid == 0 {
		return 0, callErr
	}
	return sid, nil
}

func freeSIDList(list []namedSID) {
	for _, item := range list {
		if item.ptr != 0 {
			procLocalFree.Call(item.ptr) // audit:ok frees LocalAlloc SID
		}
	}
}

func sidEqual(a, b uintptr) bool {
	if a == 0 || b == 0 {
		return false
	}
	ok, _, _ := procEqualSid.Call(a, b) // audit:ok Win32 compares two live SID pointers synchronously
	return ok != 0
}

func readRemoteBytes(src uintptr, dst []byte) {
	procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&dst[0])), src, uintptr(len(dst))) // audit:ok copies bounded bytes from live Win32 security descriptor into Go buffer
	runtime.KeepAlive(dst)
}

func currentTokenUserSID() (uintptr, []byte, error) {
	var token syscall.Token
	if err := syscall.OpenProcessToken(syscall.Handle(^uintptr(0)), syscall.TOKEN_QUERY, &token); err != nil {
		return 0, nil, err
	}
	defer token.Close()
	var needed uint32
	_ = syscall.GetTokenInformation(token, tokenUserClass, nil, 0, &needed)
	if needed == 0 || needed > 64<<10 {
		return 0, nil, fmt.Errorf("unexpected TokenUser size %d", needed)
	}
	buf := make([]byte, needed)
	if err := syscall.GetTokenInformation(token, tokenUserClass, &buf[0], needed, &needed); err != nil {
		return 0, nil, err
	}
	tu := (*syscall.Tokenuser)(unsafe.Pointer(&buf[0]))   // audit:ok buf sized by GetTokenInformation(TokenUser)
	return uintptr(unsafe.Pointer(tu.User.Sid)), buf, nil // audit:ok tu.User.Sid lies inside caller-retained buf
}

// checkPlatformWritable enforces owner and DACL safety on Windows instead of
// POSIX mode bits (Go reports 0666/0777 for writable files/directories on
// Windows, which would falsely fail world-writable checks on every file).
func checkPlatformWritable(path string, _ os.FileInfo) (bool, error) {
	wide, err := windowsLongPath(path)
	if err != nil {
		return true, fmt.Errorf("%w: %s: %v", ErrUnsafePath, path, err)
	}
	handle, err := syscall.CreateFile(
		wide,
		readControl,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil,
		syscall.OPEN_EXISTING,
		fileFlagBackupSemantics|syscall.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return true, fmt.Errorf("%w: %s: %v", ErrUnsafePath, path, err)
	}
	defer syscall.CloseHandle(handle)

	var attrs syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(handle, &attrs); err != nil {
		return true, fmt.Errorf("%w: %s: %v", ErrUnsafePath, path, err)
	}
	if attrs.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return true, fmt.Errorf("%w: %s is a reparse point/symlink, whose target can be repointed after this check", ErrUnsafePath, path)
	}

	var ownerSid, dacl, sd uintptr
	rc, _, _ := procGetSecurityInfo.Call(
		uintptr(handle),
		seFileObject,
		ownerSecurityInformation|daclSecurityInformation,
		uintptr(unsafe.Pointer(&ownerSid)), // audit:ok receives owner SID pointer inside sd
		0,
		uintptr(unsafe.Pointer(&dacl)), // audit:ok receives DACL pointer inside sd
		0,
		uintptr(unsafe.Pointer(&sd)), // audit:ok receives LocalAlloc SD pointer synchronously
	)
	if rc != 0 || sd == 0 {
		return true, fmt.Errorf("%w: %s: read Windows security descriptor failed (status %d)", ErrUnsafePath, path, rc)
	}
	defer procLocalFree.Call(sd) // audit:ok frees LocalAlloc security descriptor

	trustedOwners := []namedSID{
		{label: "SYSTEM", sddl: "S-1-5-18"},
		{label: "Administrators", sddl: "S-1-5-32-544"},
	}
	for i := range trustedOwners {
		p, err := stringToSID(trustedOwners[i].sddl)
		if err != nil {
			freeSIDList(trustedOwners)
			return true, fmt.Errorf("%w: %s: %v", ErrUnsafePath, path, err)
		}
		trustedOwners[i].ptr = p
	}
	defer freeSIDList(trustedOwners)

	selfSID, selfBuf, selfErr := currentTokenUserSID()
	defer runtime.KeepAlive(selfBuf)
	ownerOK := ownerSid != 0 && (sidEqual(ownerSid, trustedOwners[0].ptr) ||
		sidEqual(ownerSid, trustedOwners[1].ptr) ||
		(selfErr == nil && sidEqual(ownerSid, selfSID)))
	if !ownerOK {
		return true, fmt.Errorf("%w: %s is not owned by SYSTEM, Administrators, or this process", ErrUnsafePath, path)
	}

	if dacl == 0 {
		return true, fmt.Errorf("%w: %s has a NULL DACL granting unrestricted access", ErrUnsafePath, path)
	}

	untrustedTrustees := []namedSID{
		{label: "Everyone", sddl: "S-1-1-0"},
		{label: "Anonymous", sddl: "S-1-5-7"},
		{label: "Authenticated Users", sddl: "S-1-5-11"},
		{label: "Users", sddl: "S-1-5-32-545"},
		{label: "Guests", sddl: "S-1-5-32-546"},
	}
	for i := range untrustedTrustees {
		p, err := stringToSID(untrustedTrustees[i].sddl)
		if err != nil {
			freeSIDList(untrustedTrustees)
			return true, fmt.Errorf("%w: %s: %v", ErrUnsafePath, path, err)
		}
		untrustedTrustees[i].ptr = p
	}
	defer freeSIDList(untrustedTrustees)

	var sizeInfo aclSizeInfo
	ok, _, callErr := procGetACLInformation.Call(dacl, uintptr(unsafe.Pointer(&sizeInfo)), unsafe.Sizeof(sizeInfo), aclSizeInformationClass) // audit:ok fixed-size ACL_SIZE_INFORMATION output
	if ok == 0 {
		return true, fmt.Errorf("%w: %s: inspect Windows DACL: %v", ErrUnsafePath, path, callErr)
	}
	var hdr [12]byte
	for i := uint32(0); i < sizeInfo.aceCount; i++ {
		var acePtr uintptr
		ok, _, _ := procGetACE.Call(dacl, uintptr(i), uintptr(unsafe.Pointer(&acePtr))) // audit:ok acePtr points inside live sd
		if ok == 0 || acePtr == 0 {
			continue
		}
		readRemoteBytes(acePtr, hdr[:8])
		aceType := hdr[0]
		aceFlags := hdr[1]
		aceSize := binary.LittleEndian.Uint16(hdr[2:4])
		if aceFlags&inheritOnlyACEFlag != 0 || aceSize <= 8 {
			continue
		}
		var sidOff int
		switch aceType {
		case accessAllowedACEType:
			sidOff = 8
		case accessAllowedObjectACEType:
			if aceSize < 12 {
				continue
			}
			readRemoteBytes(acePtr, hdr[:12])
			objFlags := binary.LittleEndian.Uint32(hdr[8:12])
			sidOff = 12
			if objFlags&aceObjectTypePresent != 0 {
				sidOff += 16
			}
			if objFlags&aceInheritedObjectTypePres != 0 {
				sidOff += 16
			}
		default:
			continue
		}
		if int(aceSize) <= sidOff {
			continue
		}
		mask := binary.LittleEndian.Uint32(hdr[4:8])
		if mask&windowsUntrustedWriteMask == 0 {
			continue
		}
		trustee := acePtr + uintptr(sidOff)
		for _, bad := range untrustedTrustees {
			if sidEqual(trustee, bad.ptr) {
				return true, fmt.Errorf("%w: %s grants write/delete/ACL access to %s (mask 0x%08x)", ErrUnsafePath, path, bad.label, mask)
			}
		}
	}
	return true, nil
}
