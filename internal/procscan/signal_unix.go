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
