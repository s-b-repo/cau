//go:build !windows

package trust

import "os"

func checkPlatformWritable(string, os.FileInfo) (bool, error) { return false, nil }
