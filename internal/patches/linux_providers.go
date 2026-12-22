package patches

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/s-b-repo/cau/internal/nativecmd"
	"github.com/s-b-repo/cau/internal/safefs"
)

func collectLinux(ctx context.Context, result *Assessment) {
	if result.Restart.State == Unknown {
		if r := detectKernelRestart("/proc/sys/kernel/osrelease", []string{"/lib/modules", "/usr/lib/modules"}); r.State != Unknown {
			result.Restart = r
		}
	}
	if aptBin, err := nativecmd.ResolveTrusted("apt-get"); err == nil {
		collectAPTWithBin(ctx, aptBin, result, nativecmd.Unix, os.Stat, time.Now)
		return
	}
	if dnfBin, err := nativecmd.ResolveTrusted("dnf"); err == nil {
		collectDNF(ctx, dnfBin, "dnf-check-update", result, nativecmd.Unix, time.Now)
		return
	}
	if yumBin, err := nativecmd.ResolveTrusted("yum"); err == nil {
		collectDNF(ctx, yumBin, "yum-check-update", result, nativecmd.Unix, time.Now)
		return
	}
	if pacBin, err := nativecmd.ResolveTrusted("pacman"); err == nil {
		collectPacman(ctx, pacBin, result, nativecmd.Unix, time.Now)
		return
	}
	if zypBin, err := nativecmd.ResolveTrusted("zypper"); err == nil {
		collectZypper(ctx, zypBin, result, nativecmd.Unix, time.Now)
		return
	}
	if apkBin, err := nativecmd.ResolveTrusted("apk"); err == nil {
		collectAPK(ctx, apkBin, result, nativecmd.Unix, time.Now)
		return
	}
	result.Warnings = append(result.Warnings, "no supported Linux patch provider (apt, dnf, yum, pacman, zypper, apk) found on this host")
}

func collectAPTWithBin(ctx context.Context, bin string, result *Assessment, query nativeQuery, stat func(string) (os.FileInfo, error), now func() time.Time) {
	if bin == aptGet {
		collectAPT(ctx, result, query, stat, now)
		return
	}
	wrapped := func(c context.Context, path string, args ...string) ([]byte, bool, error) {
		if path == aptGet {
			path = bin
		}
		return query(c, path, args...)
	}
	collectAPT(ctx, result, wrapped, stat, now)
}

func collectDNF(ctx context.Context, bin, source string, result *Assessment, query nativeQuery, now func() time.Time) {
	result.Source = source
	result.AssessmentStatus = Unknown
	out, warned, err := query(ctx, bin, "-q", "check-update", "--cacheonly")
	// dnf/yum exit 100 when updates are available and 0 when none are available.
	if err != nil && !strings.Contains(err.Error(), "exit status 100") { // audit:ok nativeQuery interface wraps exit code without importing os/exec
		result.Warnings = append(result.Warnings, source+" cache query did not complete")
		return
	}
	updates := parseDNFUpdates(out)
	result.Updates = updates
	assessedAt := now().UTC()
	result.AssessedAt = &assessedAt
	result.Metadata = Metadata{Status: Unknown}
	result.AssessmentStatus = Complete
	if warned {
		result.AssessmentStatus = Partial
		result.Warnings = append(result.Warnings, source+" reported diagnostics during collection")
	}
	result.Warnings = append(result.Warnings, source+" used local cached metadata only; freshness is unknown")
}

func parseDNFUpdates(data []byte) []Update {
	updates := []Update{}
	seen := map[string]bool{}
	s := bufio.NewScanner(bytes.NewReader(data))
	s.Buffer(make([]byte, 0, 4096), 64<<10)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" || strings.HasPrefix(line, "Obsoleting ") || strings.HasPrefix(line, "Security:") {
			if strings.HasPrefix(line, "Obsoleting ") {
				break
			}
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		nameArch, cand := fields[0], fields[1]
		name, arch := nameArch, ""
		if idx := strings.LastIndexByte(nameArch, '.'); idx > 0 {
			name, arch = nameArch[:idx], nameArch[idx+1:]
		}
		if !nativeToken.MatchString(name) || !nativeToken.MatchString(cand) {
			continue
		}
		key := name + ":" + arch
		if seen[key] {
			continue
		}
		seen[key] = true
		updates = append(updates, Update{ID: name, CandidateVersion: cand, Architecture: arch})
	}
	_ = s.Err() // audit:ok in-memory bytes.NewReader bounded to 64 KiB lines
	sortUpdates(updates)
	return updates
}

func collectPacman(ctx context.Context, bin string, result *Assessment, query nativeQuery, now func() time.Time) {
	result.Source = "pacman-query-upgrades"
	result.AssessmentStatus = Unknown
	out, warned, err := query(ctx, bin, "-Qu")
	// pacman -Qu exits 1 with no output when all packages are up to date.
	if err != nil && !(strings.Contains(err.Error(), "exit status 1") && len(bytes.TrimSpace(out)) == 0) { // audit:ok nativeQuery interface wraps exit code without importing os/exec
		result.Warnings = append(result.Warnings, "pacman -Qu did not complete")
		return
	}
	updates := parsePacmanUpdates(out)
	result.Updates = updates
	assessedAt := now().UTC()
	result.AssessedAt = &assessedAt
	result.Metadata = Metadata{Status: Unknown}
	result.AssessmentStatus = Complete
	if warned {
		result.AssessmentStatus = Partial
		result.Warnings = append(result.Warnings, "pacman reported diagnostics during collection")
	}
	result.Warnings = append(result.Warnings, "pacman -Qu uses local sync database only; freshness is unknown")
}

func parsePacmanUpdates(data []byte) []Update {
	updates := []Update{}
	seen := map[string]bool{}
	s := bufio.NewScanner(bytes.NewReader(data))
	s.Buffer(make([]byte, 0, 4096), 64<<10)
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) < 4 || fields[2] != "->" {
			continue
		}
		id, inst, cand := fields[0], fields[1], fields[3]
		if !nativeToken.MatchString(id) || !nativeToken.MatchString(inst) || !nativeToken.MatchString(cand) || seen[id] {
			continue
		}
		seen[id] = true
		updates = append(updates, Update{ID: id, InstalledVersion: inst, CandidateVersion: cand})
	}
	_ = s.Err() // audit:ok in-memory bytes.NewReader bounded to 64 KiB lines
	sortUpdates(updates)
	return updates
}

func collectZypper(ctx context.Context, bin string, result *Assessment, query nativeQuery, now func() time.Time) {
	result.Source = "zypper-list-updates"
	result.AssessmentStatus = Unknown
	out, warned, err := query(ctx, bin, "--non-interactive", "--no-refresh", "list-updates")
	if err != nil {
		result.Warnings = append(result.Warnings, "zypper list-updates did not complete")
		return
	}
	result.Updates = parseZypperUpdates(out)
	assessedAt := now().UTC()
	result.AssessedAt = &assessedAt
	result.Metadata = Metadata{Status: Unknown}
	result.AssessmentStatus = Complete
	if warned {
		result.AssessmentStatus = Partial
		result.Warnings = append(result.Warnings, "zypper reported diagnostics during collection")
	}
	result.Warnings = append(result.Warnings, "zypper --no-refresh uses local cached metadata only; freshness is unknown")
}

func parseZypperUpdates(data []byte) []Update {
	updates := []Update{}
	seen := map[string]bool{}
	s := bufio.NewScanner(bytes.NewReader(data))
	s.Buffer(make([]byte, 0, 4096), 64<<10)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if !strings.HasPrefix(line, "v |") && !strings.HasPrefix(line, "v|") {
			continue
		}
		cols := strings.Split(line, "|")
		if len(cols) < 6 {
			continue
		}
		id := strings.TrimSpace(cols[2])
		inst := strings.TrimSpace(cols[3])
		cand := strings.TrimSpace(cols[4])
		arch := strings.TrimSpace(cols[5])
		if !nativeToken.MatchString(id) || !nativeToken.MatchString(cand) {
			continue
		}
		key := id + ":" + arch
		if seen[key] {
			continue
		}
		seen[key] = true
		updates = append(updates, Update{ID: id, InstalledVersion: inst, CandidateVersion: cand, Architecture: arch})
	}
	_ = s.Err() // audit:ok in-memory bytes.NewReader bounded to 64 KiB lines
	sortUpdates(updates)
	return updates
}

func collectAPK(ctx context.Context, bin string, result *Assessment, query nativeQuery, now func() time.Time) {
	result.Source = "apk-version"
	result.AssessmentStatus = Unknown
	out, warned, err := query(ctx, bin, "version", "-l", "<")
	if err != nil {
		result.Warnings = append(result.Warnings, "apk version check did not complete")
		return
	}
	result.Updates = parseAPKUpdates(out)
	assessedAt := now().UTC()
	result.AssessedAt = &assessedAt
	result.Metadata = Metadata{Status: Current}
	result.AssessmentStatus = Complete
	if warned {
		result.AssessmentStatus = Partial
		result.Warnings = append(result.Warnings, "apk reported diagnostics during collection")
	}
}

func parseAPKUpdates(data []byte) []Update {
	updates := []Update{}
	seen := map[string]bool{}
	s := bufio.NewScanner(bytes.NewReader(data))
	s.Buffer(make([]byte, 0, 4096), 64<<10)
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) < 3 || fields[1] != "<" {
			continue
		}
		pkgVer, cand := fields[0], fields[2]
		id, inst := splitAPKNameVersion(pkgVer)
		if id == "" || !nativeToken.MatchString(id) || !nativeToken.MatchString(cand) || seen[id] {
			continue
		}
		seen[id] = true
		updates = append(updates, Update{ID: id, InstalledVersion: inst, CandidateVersion: cand})
	}
	_ = s.Err() // audit:ok in-memory bytes.NewReader bounded to 64 KiB lines
	sortUpdates(updates)
	return updates
}

func splitAPKNameVersion(s string) (name, ver string) {
	// Alpine package-version format: <name>-<ver>-r<rel> (e.g. openssl-3.1.4-r5).
	for i := len(s) - 1; i > 0; i-- {
		if s[i] == '-' && i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '9' {
			// Check if this is the start of the version (not -rN release suffix).
			return s[:i], s[i+1:]
		}
	}
	return s, ""
}

func sortUpdates(updates []Update) {
	slices.SortFunc(updates, func(a, b Update) int {
		if order := strings.Compare(a.ID, b.ID); order != 0 {
			return order
		}
		return strings.Compare(a.Architecture, b.Architecture)
	})
}

// detectKernelRestart checks whether the running kernel release still has its
// modules directory on disk while a different kernel module tree is installed —
// a distro-neutral indicator that a kernel upgrade awaits a reboot.
func detectKernelRestart(osreleasePath string, moduleDirs []string) Restart {
	raw, err := safefs.ReadFile(osreleasePath, 256)
	if err != nil {
		return Restart{State: Unknown}
	}
	running := strings.TrimSpace(string(raw))
	if running == "" {
		return Restart{State: Unknown}
	}
	for _, dir := range moduleDirs {
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) == 0 {
			continue
		}
		hasRunning := false
		hasOther := false
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			if e.Name() == running {
				hasRunning = true
			} else {
				hasOther = true
			}
		}
		if !hasRunning && hasOther {
			return Restart{
				State:  Pending,
				Source: "kernel-modules-mismatch",
				Reason: "running kernel " + running + " has no " + filepath.Join(dir, running) + " tree while another kernel is installed",
			}
		}
		if hasRunning {
			return Restart{State: Unknown}
		}
	}
	return Restart{State: Unknown}
}
