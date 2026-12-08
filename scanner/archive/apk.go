package archive

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"io"
	"sort"
	"strings"
	"unicode/utf16"

	"github.com/s-b-repo/cau/scanner/tradecraft"
)

// Android APK container inspection: when a ZIP carries both AndroidManifest.xml
// and classes*.dex, inspect the binary AXML string pool for high-risk spyware /
// banking-trojan permission combinations and run bounded DEX bytecode analysis.

const (
	maxAPKManifestBytes = 2 << 20
	maxAPKDEXBytes      = 8 << 20
	maxAPKDEXFiles      = 4
	scoreAPKTrojanPerms = 8
	scoreAPKDEXAbuse    = 8
)

type apkInfo struct {
	manifest *zip.File
	dexFiles []*zip.File
}

func (a *apkInfo) note(f *zip.File) {
	lower := strings.ToLower(strings.TrimPrefix(f.Name, "./"))
	switch {
	case lower == "androidmanifest.xml":
		a.manifest = f
	case !strings.Contains(lower, "/") && strings.HasPrefix(lower, "classes") && strings.HasSuffix(lower, ".dex"):
		if len(a.dexFiles) < maxAPKDEXFiles {
			a.dexFiles = append(a.dexFiles, f)
		}
	}
}

func (a *apkInfo) isAPK() bool {
	return a.manifest != nil && len(a.dexFiles) > 0
}

func (a *apkInfo) inspect(c *collector) {
	c.format = "android-apk"
	if a.manifest != nil && a.manifest.Flags&0x1 == 0 {
		if data, ok := readZipBounded(a.manifest, maxAPKManifestBytes); ok {
			perms := extractAXMLPermissions(data)
			if combo, bad := dangerousAPKPermCombo(perms); bad {
				c.ooxml = append(c.ooxml, Finding{
					Class:     "archive.apk.trojan-permissions",
					Score:     scoreAPKTrojanPerms,
					Technique: "T1056.001",
					Via:       a.manifest.Name,
					Detail:    "Android APK manifest requests a high-risk banking-trojan/spyware permission combination",
					Evidence:  strings.Join(combo, " + "),
				})
			}
		}
	}
	for _, dex := range a.dexFiles {
		if dex.Flags&0x1 != 0 {
			continue
		}
		data, ok := readZipBounded(dex, maxAPKDEXBytes)
		if !ok {
			continue
		}
		res := tradecraft.Analyze(data, tradecraft.Options{})
		if !res.Detected() {
			continue
		}
		for _, f := range res.Findings {
			if f.Score < tradecraft.DefaultThreshold {
				continue
			}
			c.ooxml = append(c.ooxml, Finding{
				Class:     "archive.apk.malicious-dex",
				Score:     scoreAPKDEXAbuse,
				Technique: f.Technique,
				Via:       dex.Name,
				Detail:    "Android APK DEX payload: " + f.Detail,
				Evidence:  f.Evidence,
			})
			break
		}
	}
}

func readZipBounded(f *zip.File, limit int64) ([]byte, bool) {
	if int64(f.UncompressedSize64) > limit {
		return nil, false
	}
	rc, err := f.Open()
	if err != nil {
		return nil, false
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, false
	}
	return data, true
}

// extractAXMLPermissions extracts `android.permission.*` tokens from an
// AndroidManifest.xml (both binary AXML UTF-16LE / UTF-8 string pools and
// plain XML).
func extractAXMLPermissions(data []byte) map[string]bool {
	perms := map[string]bool{}
	addPermsFromText := func(text string) {
		const prefix = "android.permission."
		off := 0
		for {
			i := strings.Index(text[off:], prefix)
			if i < 0 {
				break
			}
			start := off + i + len(prefix)
			end := start
			for end < len(text) {
				ch := text[end]
				if (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_' {
					end++
					continue
				}
				break
			}
			if end > start {
				perms[text[start:end]] = true
			}
			off = end
		}
	}

	// UTF-8 / ASCII scan (covers plain XML and UTF-8 AXML string pools).
	addPermsFromText(string(data))

	// UTF-16LE scan (standard Android binary AXML string pool encoding).
	if len(data) >= 8 && bytes.Contains(data, []byte{'a', 0, 'n', 0, 'd', 0, 'r', 0, 'o', 0, 'i', 0, 'd', 0, '.', 0, 'p', 0}) {
		n := len(data) / 2
		u16 := make([]uint16, n)
		for i := range n {
			u16[i] = binary.LittleEndian.Uint16(data[2*i : 2*i+2])
		}
		addPermsFromText(string(utf16.Decode(u16)))
	}
	return perms
}

func dangerousAPKPermCombo(perms map[string]bool) ([]string, bool) {
	has := func(k string) bool { return perms[k] }
	if has("BIND_ACCESSIBILITY_SERVICE") {
		var combo []string
		combo = append(combo, "BIND_ACCESSIBILITY_SERVICE")
		for _, p := range []string{"RECEIVE_SMS", "READ_SMS", "SEND_SMS", "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES", "BIND_DEVICE_ADMIN"} {
			if has(p) {
				combo = append(combo, p)
			}
		}
		if len(combo) >= 2 {
			sort.Strings(combo)
			return combo, true
		}
	}
	if has("RECEIVE_SMS") && has("SEND_SMS") && (has("RECEIVE_BOOT_COMPLETED") || has("SYSTEM_ALERT_WINDOW")) {
		combo := []string{"RECEIVE_SMS", "SEND_SMS"}
		if has("RECEIVE_BOOT_COMPLETED") {
			combo = append(combo, "RECEIVE_BOOT_COMPLETED")
		}
		if has("SYSTEM_ALERT_WINDOW") {
			combo = append(combo, "SYSTEM_ALERT_WINDOW")
		}
		sort.Strings(combo)
		return combo, true
	}
	return nil, false
}
