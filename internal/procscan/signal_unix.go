//go:build unix

package procscan

import (
	"fmt"
	"os"
	"syscall"
)

func signalProcess(target *os.Process, a Action) error {
	var sig syscall.Signal
	switch a {
	case ActionStop:
		sig = syscall.SIGSTOP
	case ActionKill:
		sig = syscall.SIGKILL
	default:
		return fmt.Errorf("unknown action %q", a)
	}
	return target.Signal(sig)
}

func fileOwnerUID(path string) (int, bool) {
	fi, err := os.Lstat(path)
	if err != nil {
		return 0, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Uid), true
}
