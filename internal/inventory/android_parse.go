package inventory

import (
	"bufio"
	"bytes"
	"strings"
)

// parseAndroidPackages parses `cmd package list packages -f --show-versioncode`
// (or `-f` on older Android releases without --show-versioncode):
//
//	package:/data/app/~~Q2Fu==/com.example-1==/base.apk=com.example versionCode:42
//	package:/system/priv-app/Settings/Settings.apk=com.android.settings
//
// The APK path itself may contain '=' characters, so the package name is taken
// from the segment after the last '=' in the first whitespace-delimited field.
func parseAndroidPackages(c Collection, data []byte) Collection {
	s := bufio.NewScanner(bytes.NewReader(data))
	s.Buffer(make([]byte, 0, 4096), 64<<10)
	seen := make(map[[2]string]bool)
	malformed := false
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" {
			continue
		}
		rest, ok := strings.CutPrefix(line, "package:")
		if !ok {
			malformed = true
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			malformed = true
			continue
		}
		eq := strings.LastIndexByte(fields[0], '=')
		if eq <= 0 || eq == len(fields[0])-1 {
			malformed = true
			continue
		}
		name := fields[0][eq+1:]
		version := "unknown"
		for _, f := range fields[1:] {
			if v, found := strings.CutPrefix(f, "versionCode:"); found && v != "" {
				version = v
			}
		}
		if !validPackageField(name) || !validPackageField(version) {
			malformed = true
			continue
		}
		key := [2]string{name, version}
		if seen[key] {
			continue
		}
		if len(c.Packages) == maxPackages {
			c.fail(nil, "package count exceeds the limit")
			return c
		}
		seen[key] = true
		c.Packages = append(c.Packages, Package{
			ID:      name,
			Name:    name,
			Version: version,
		})
	}
	if malformed || s.Err() != nil {
		c.fail(s.Err(), "invalid Android package manager output")
	}
	if len(c.Packages) == 0 && c.Status == Complete {
		c.fail(nil, "Android package manager returned no packages")
	}
	return c
}
