//go:build !windows

package quarantine

import "os"

func restrictVaultDirACL(string) error                                        { return nil }
func isWindowsReparsePoint(string) (bool, error)                              { return false, nil }
func platformWriteFileAtomic(string, []byte, os.FileMode, bool) (bool, error) { return false, nil }
