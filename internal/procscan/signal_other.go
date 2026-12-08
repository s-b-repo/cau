//go:build !unix

package procscan

import (
	"errors"
	"os"
)

func signalProcess(*os.Process, Action) error {
	return errors.New("process response is not supported on this platform")
}

func fileOwnerUID(string) (int, bool) { return 0, false }
