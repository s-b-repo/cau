package resources

import (
	"slices"
	"testing"
)

func TestRootsForOSOmitsUnixShareDirsOnWindows(t *testing.T) {
	win := rootsForOS("windows")
	for _, unix := range []string{"/usr/local/share/cau", "/usr/share/cau"} {
		if slices.Contains(win, unix) {
			t.Errorf("rootsForOS(windows) must not include %q, got %v", unix, win)
		}
	}

	linux := rootsForOS("linux")
	for _, unix := range []string{"/usr/local/share/cau", "/usr/share/cau"} {
		if !slices.Contains(linux, unix) {
			t.Errorf("rootsForOS(linux) missing %q, got %v", unix, linux)
		}
	}
}
