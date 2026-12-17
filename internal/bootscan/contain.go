package bootscan

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// errEscapesRoot marks a path whose fully-resolved location leaves the
// granted root: a sysfs or efivarfs entry planted as a symlink to a file
// outside the tree must never be read through the scan.
var errEscapesRoot = errors.New("resolves outside the granted root")

// fsRoot is a granted tree root with its own symlinks resolved. Every path
// read under it is containment-checked against it first: in-root symlinks
// (real sysfs is full of them, e.g. bus/pci/devices/<addr> -> devices/…)
// still resolve and read; a target that resolves outside is refused before
// anything is opened, mirroring hwanchor's sysfs containment.
type fsRoot struct {
	real string
}

func resolveRoot(root string) (*fsRoot, error) {
	real, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, err
	}
	real, err = filepath.Abs(real)
	if err != nil {
		return nil, err
	}
	return &fsRoot{real: filepath.Clean(real)}, nil
}

func underRoot(real, root string) bool {
	if real == root {
		return true
	}
	prefix := root
	if !strings.HasSuffix(prefix, string(os.PathSeparator)) {
		prefix += string(os.PathSeparator)
	}
	return strings.HasPrefix(real, prefix)
}

// resolve returns the symlink-resolved location of path, requiring it to lie
// inside the granted root. Absent paths surface the EvalSymlinks error.
func (r *fsRoot) resolve(path string) (string, error) {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	real = filepath.Clean(real)
	if !underRoot(real, r.real) {
		return "", fmt.Errorf("%w: %s", errEscapesRoot, path)
	}
	return real, nil
}

func isEscape(err error) bool { return errors.Is(err, errEscapesRoot) }
