//go:build windows

package quarantine

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

const (
	writeDAC                  = 0x00040000
	seFileObject              = 1
	daclSecurityInfo          = 0x00000004
	protectedDACLSecurityInfo = 0x80000000
	fileFlagBackupSemantics   = 0x02000000
	sddlRevision1             = 1
	moveFileReplaceExisting   = 0x1
	moveFileWriteThrough      = 0x8
	tokenUserInfoClass        = 1
	invalidFileAttributes     = ^uint32(0)
	errInvalidFunction        = syscall.Errno(1)
	errNotSupported           = syscall.Errno(50)
	errAlreadyExists          = syscall.Errno(183)
	errFileExists             = syscall.Errno(80)
)

var (
	qAdvapi32                     = syscall.NewLazyDLL("advapi32.dll")
	qKernel32                     = syscall.NewLazyDLL("kernel32.dll")
	procConvertStringSDToSDW      = qAdvapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	procGetSecurityDescriptorDacl = qAdvapi32.NewProc("GetSecurityDescriptorDacl")
	procConvertSidToStringSidW    = qAdvapi32.NewProc("ConvertSidToStringSidW")
	procSetSecurityInfo           = qAdvapi32.NewProc("SetSecurityInfo")
	procMoveFileExW               = qKernel32.NewProc("MoveFileExW")
	procGetFileAttributesW        = qKernel32.NewProc("GetFileAttributesW")
	procRtlMoveMemory             = qKernel32.NewProc("RtlMoveMemory")
	procLstrlenW                  = qKernel32.NewProc("lstrlenW")
	procLocalFree                 = qKernel32.NewProc("LocalFree")
)

func currentUserSIDString() (string, error) {
	var token syscall.Token
	if err := syscall.OpenProcessToken(syscall.Handle(^uintptr(0)), syscall.TOKEN_QUERY, &token); err != nil {
		return "", err
	}
	defer token.Close()
	var needed uint32
	_ = syscall.GetTokenInformation(token, tokenUserInfoClass, nil, 0, &needed)
	if needed == 0 || needed > 64<<10 {
		return "", fmt.Errorf("unexpected TokenUser size %d", needed)
	}
	buf := make([]byte, needed)
	if err := syscall.GetTokenInformation(token, tokenUserInfoClass, &buf[0], needed, &needed); err != nil {
		return "", err
	}
	tu := (*syscall.Tokenuser)(unsafe.Pointer(&buf[0])) // audit:ok buf sized by GetTokenInformation(TokenUser)
	var strPtr uintptr
	ok, _, callErr := procConvertSidToStringSidW.Call(uintptr(unsafe.Pointer(tu.User.Sid)), uintptr(unsafe.Pointer(&strPtr))) // audit:ok Win32 converts live SID into LocalAlloc UTF-16 string
	runtime.KeepAlive(buf)
	if ok == 0 || strPtr == 0 {
		return "", callErr
	}
	defer procLocalFree.Call(strPtr) // audit:ok frees LocalAlloc string
	n, _, _ := procLstrlenW.Call(strPtr)
	if n == 0 || n > 255 {
		return "", errors.New("unexpected SID string length")
	}
	wide := make([]uint16, n)                                              // audit:ok bounded to 1..255 by check above
	procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&wide[0])), strPtr, n*2) // audit:ok copies bounded UTF-16 SID string into Go slice
	runtime.KeepAlive(wide)
	return syscall.UTF16ToString(wide), nil
}

// restrictVaultDirACL replaces inherited permissions on the quarantine vault
// directory with a protected DACL granting Full Control only to LocalSystem,
// BUILTIN\Administrators, and the current process user. Filesystems that do not
// support ACLs (e.g. FAT32/exFAT) return without error.
func restrictVaultDirACL(dir string) error {
	wide, err := windowsPathUTF16(dir)
	if err != nil {
		return err
	}
	handle, err := syscall.CreateFile(
		wide,
		writeDAC,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil,
		syscall.OPEN_EXISTING,
		fileFlagBackupSemantics|syscall.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		if errors.Is(err, errInvalidFunction) || errors.Is(err, errNotSupported) {
			return nil
		}
		return err
	}
	defer syscall.CloseHandle(handle)

	var attrs syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(handle, &attrs); err != nil {
		return err
	}
	if attrs.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 || attrs.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return fmt.Errorf("%s is not a regular directory", dir)
	}

	sddl := "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	if userSID, err := currentUserSIDString(); err == nil && userSID != "" &&
		userSID != "S-1-5-18" && userSID != "S-1-5-32-544" {
		sddl += "(A;OICI;FA;;;" + userSID + ")"
	}
	sddlPtr, err := syscall.UTF16PtrFromString(sddl)
	if err != nil {
		return err
	}
	var sd uintptr
	ok, _, callErr := procConvertStringSDToSDW.Call(
		uintptr(unsafe.Pointer(sddlPtr)), // audit:ok NUL-terminated UTF-16 SDDL passed synchronously
		sddlRevision1,
		uintptr(unsafe.Pointer(&sd)), // audit:ok receives LocalAlloc SD pointer synchronously
		0,
	)
	if ok == 0 || sd == 0 {
		return callErr
	}
	defer procLocalFree.Call(sd) // audit:ok frees LocalAlloc security descriptor

	var present, defaulted uint32
	var dacl uintptr
	ok, _, callErr = procGetSecurityDescriptorDacl.Call(
		sd,
		uintptr(unsafe.Pointer(&present)),   // audit:ok BOOL output filled synchronously
		uintptr(unsafe.Pointer(&dacl)),      // audit:ok DACL pointer inside live sd
		uintptr(unsafe.Pointer(&defaulted)), // audit:ok BOOL output filled synchronously
	)
	if ok == 0 || present == 0 || dacl == 0 {
		return fmt.Errorf("extract protected vault DACL: %w", callErr)
	}
	rc, _, _ := procSetSecurityInfo.Call(
		uintptr(handle),
		seFileObject,
		daclSecurityInfo|protectedDACLSecurityInfo,
		0, 0, dacl, 0,
	) // audit:ok synchronous Win32 DACL update on verified non-reparse directory handle
	if rc != 0 {
		errno := syscall.Errno(rc)
		if errors.Is(errno, errInvalidFunction) || errors.Is(errno, errNotSupported) {
			return nil
		}
		return fmt.Errorf("apply protected vault DACL: %w", errno)
	}
	return nil
}

func isWindowsReparsePoint(path string) (bool, error) {
	wide, err := windowsPathUTF16(path)
	if err != nil {
		return false, err
	}
	attrs, _, callErr := procGetFileAttributesW.Call(uintptr(unsafe.Pointer(wide))) // audit:ok Win32 reads attributes for NUL-terminated UTF-16 path
	if uint32(attrs) == invalidFileAttributes {
		if errors.Is(callErr, syscall.ERROR_FILE_NOT_FOUND) || errors.Is(callErr, syscall.ERROR_PATH_NOT_FOUND) {
			return false, nil
		}
		return false, callErr
	}
	return uint32(attrs)&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0, nil
}

func windowsLongString(path string) (string, error) {
	if path == "" {
		return "", errors.New("empty path")
	}
	if !strings.HasPrefix(path, `\\?\`) && !strings.HasPrefix(path, `\\.\`) {
		abs, err := filepath.Abs(path)
		if err != nil {
			return "", err
		}
		abs = strings.ReplaceAll(abs, "/", `\`)
		if unc, ok := strings.CutPrefix(abs, `\\`); ok {
			return `\\?\UNC\` + unc, nil
		}
		return `\\?\` + abs, nil
	}
	return path, nil
}

// platformWriteFileAtomic handles Windows long paths (\\?\) and avoids os.Link
// failures on non-NTFS filesystems (FAT32/exFAT/WebDAV) via MoveFileExW.
func platformWriteFileAtomic(path string, data []byte, _ os.FileMode, overwrite bool) (bool, error) {
	longPath, err := windowsLongString(path)
	if err != nil {
		return true, err
	}
	dir := filepath.Dir(longPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return true, err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return true, err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return true, err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return true, err
	}
	if err := tmp.Close(); err != nil {
		return true, err
	}
	srcPtr, err := windowsPathUTF16(tmpName)
	if err != nil {
		return true, err
	}
	dstPtr, err := windowsPathUTF16(longPath)
	if err != nil {
		return true, err
	}
	flags := uint32(moveFileWriteThrough)
	if overwrite {
		flags |= moveFileReplaceExisting
	}
	ok, _, callErr := procMoveFileExW.Call(uintptr(unsafe.Pointer(srcPtr)), uintptr(unsafe.Pointer(dstPtr)), uintptr(flags)) // audit:ok Win32 synchronous atomic rename
	if ok == 0 {
		if !overwrite && (errors.Is(callErr, errAlreadyExists) || errors.Is(callErr, errFileExists)) {
			return true, ErrExists
		}
		return true, callErr
	}
	return true, nil
}
