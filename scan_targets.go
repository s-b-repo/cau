package main

import (
	"path/filepath"
	"strings"

	"github.com/s-b-repo/cau/internal/report"
	"github.com/s-b-repo/cau/internal/targets"
)

// scanTargetOptions returns the discovery options used by `cau scan --external`,
// `--wine`, and `--vms`. Overridden in tests to point at fixture trees.
var scanTargetOptions = func() targets.Options {
	return targets.Options{IncludeEnvWinePrefix: true}
}

func isRawDiskExt(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".raw", ".img", ".ova":
		return true
	}
	return false
}

func resolveScanTargets(f scanFlags, status func(string, ...interface{})) []string {
	opts := scanTargetOptions()
	var out []string
	seen := make(map[string]bool)
	add := func(p string) {
		if p == "" {
			return
		}
		clean := filepath.Clean(p)
		if !seen[clean] {
			seen[clean] = true
			out = append(out, clean)
		}
	}

	if f.external {
		mounts := targets.DiscoverExternalStorage(opts)
		if len(mounts) == 0 {
			status("[*] No mounted external storage found")
		} else {
			names := make([]string, 0, len(mounts))
			for _, m := range mounts {
				names = append(names, m.Path)
				add(m.Path)
			}
			status("[*] Discovered %d external storage mount(s): %s", len(mounts), report.TermSafe(strings.Join(names, ", ")))
		}
	}

	if f.wine {
		prefixes := targets.DiscoverWinePrefixes(opts)
		if len(prefixes) == 0 {
			status("[*] No Wine/Proton prefixes found")
		} else {
			names := make([]string, 0, len(prefixes))
			for _, p := range prefixes {
				names = append(names, p.Path+" ("+p.Kind+")")
				add(p.Path)
			}
			status("[*] Discovered %d Wine/Proton prefix(es): %s", len(prefixes), report.TermSafe(strings.Join(names, ", ")))
		}
	}

	if f.vms {
		vms := targets.DiscoverVMs(opts)
		vmPaths := 0
		before := len(out)
		for _, vm := range vms {
			for _, p := range vm.ScanDirs() {
				add(p)
			}
		}
		// Include libvirt hooks/configs if present on the host.
		for _, d := range targets.VMWatchDirs(opts, nil) {
			add(d)
		}
		vmPaths = len(out) - before
		if len(vms) == 0 && vmPaths == 0 {
			status("[*] No installed VMs found")
		} else {
			status("[*] Discovered %d installed VM(s) (%d scan path(s); large virtual disk blobs skipped)", len(vms), vmPaths)
		}
	}

	return out
}
