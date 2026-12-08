//go:build windows

package targets

import (
	"os"
	"syscall"
	"unsafe"
)

const (
	driveRemovable = 2
	driveCDROM     = 5
)

var (
	targetsKernel32  = syscall.NewLazyDLL("kernel32.dll")
	getLogicalDrives = targetsKernel32.NewProc("GetLogicalDrives")
	getDriveTypeW    = targetsKernel32.NewProc("GetDriveTypeW")
)

func discoverPlatformExternalStorage(_ Options) []ExternalMount {
	mask, _, _ := getLogicalDrives.Call()
	if mask == 0 {
		return nil
	}
	var out []ExternalMount
	bit := uintptr(1)
	for i := 0; i < 26; i++ {
		if mask&bit != 0 {
			root := string(rune('A'+i)) + `:\`
			ptr, err := syscall.UTF16PtrFromString(root)
			if err == nil {
				dt, _, _ := getDriveTypeW.Call(uintptr(unsafe.Pointer(ptr))) // audit:ok Win32 GetDriveTypeW takes NUL-terminated UTF-16 drive root pointer
				transport := ""
				switch dt {
				case driveRemovable:
					transport = "removable"
				case driveCDROM:
					transport = "optical"
				}
				if transport != "" {
					if fi, statErr := os.Stat(root); statErr == nil && fi.IsDir() {
						out = append(out, ExternalMount{
							Path:      root,
							Device:    root,
							Removable: true,
							Transport: transport,
						})
					}
				}
			}
		}
		bit <<= 1
	}
	return out
}
