//go:build darwin

package main

import (
	"os"
	"syscall"
	"time"
)

// fileNode is the part of a file's stamp its writer cannot choose. On macOS
// syscall.Stat_t carries the device, inode and status-change timestamp
// (Ctimespec), matching Linux's tamper-evident stamp.
type fileNode struct {
	dev, ino             uint64
	ctimeSec, ctimeNanos int64
}

func nodeOf(fi os.FileInfo) fileNode {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fileNode{}
	}
	sec, nanos := st.Ctimespec.Unix()
	return fileNode{uint64(st.Dev), uint64(st.Ino), sec, nanos}
}

// changedAt is when the file last changed, as the kernel recorded it.
func changedAt(fi os.FileInfo) time.Time {
	n := nodeOf(fi)
	return time.Unix(n.ctimeSec, n.ctimeNanos)
}
