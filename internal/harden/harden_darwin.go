//go:build darwin

package harden

import "syscall"

// ProtectMemory disables core dumps on macOS by setting RLIMIT_CORE to zero,
// keeping the agent's in-memory trust anchor, rules, and config out of crash
// dump files.
func ProtectMemory() (applied bool, err error) {
	lim := syscall.Rlimit{Cur: 0, Max: 0}
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &lim); err != nil {
		return false, err
	}
	return true, nil
}

// LockPrivileges is an honest no-op on macOS, which has no PR_SET_NO_NEW_PRIVS
// equivalent.
func LockPrivileges() (applied bool, err error) { return false, nil }

func supported() bool { return true }
