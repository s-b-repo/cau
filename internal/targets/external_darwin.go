//go:build darwin

package targets

import (
	"os"
	"path/filepath"
	"sort"
)

func discoverPlatformExternalStorage(_ Options) []ExternalMount {
	entries, err := os.ReadDir("/Volumes")
	if err != nil { // audit:ok /Volumes absent or unreadable returns empty mount list
		return nil
	}
	var out []ExternalMount
	for _, e := range entries {
		if e.Type()&os.ModeSymlink != 0 {
			continue // e.g. /Volumes/Macintosh HD -> /
		}
		if !e.IsDir() {
			continue
		}
		p := filepath.Join("/Volumes", e.Name())
		out = append(out, ExternalMount{
			Path:      p,
			Removable: true,
			Transport: "volume",
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}
