//go:build linux

package posture

import "syscall"

const bpfFSMagic = 0xcafe4a11 // BPF_FS_MAGIC

func isBPFFSMount(path string) bool {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil { // audit:ok unreadable/absent path reports unmounted so caller emits remediation
		return false
	}
	return uint64(st.Type) == bpfFSMagic
}
