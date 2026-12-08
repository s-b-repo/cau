package archive

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"testing"
	"unicode/utf16"
)

func buildTestAPK(t *testing.T, manifest, dex []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, entry := range []struct {
		name string
		data []byte
	}{
		{"AndroidManifest.xml", manifest},
		{"classes.dex", dex},
	} {
		w, err := zw.Create(entry.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(entry.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func encodeUTF16LE(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, len(u)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(out[2*i:], c)
	}
	return out
}

func TestAndroidAPKInspection(t *testing.T) {
	// Malicious APK with UTF-16LE binary AXML permissions + dynamic DEX loader.
	axml := append([]byte{0x03, 0x00, 0x08, 0x00},
		encodeUTF16LE("android.permission.BIND_ACCESSIBILITY_SERVICE\x00android.permission.RECEIVE_SMS\x00android.permission.SYSTEM_ALERT_WINDOW")...)
	dex := append([]byte{'d', 'e', 'x', '\n', '0', '3', '9', 0x00, 0x00},
		[]byte("Ldalvik/system/DexClassLoader;\x00/sdcard/Download/drop.dex\x00")...)
	apk := buildTestAPK(t, axml, dex)
	res := Analyze(apk, Options{})
	if res.Parsed == nil || res.Parsed.Format != "android-apk" || !res.Detected() {
		t.Fatalf("malicious APK not detected: parsed=%+v score=%d findings=%+v", res.Parsed, res.Score, res.Findings)
	}
	classes := map[string]bool{}
	for _, f := range res.Findings {
		classes[f.Class] = true
	}
	if !classes["archive.apk.trojan-permissions"] || !classes["archive.apk.malicious-dex"] {
		t.Errorf("missing expected APK findings: %+v", res.Findings)
	}

	// Benign APK with normal INTERNET permission and clean DEX.
	cleanAXML := append([]byte{0x03, 0x00, 0x08, 0x00},
		encodeUTF16LE("android.permission.INTERNET\x00android.permission.ACCESS_NETWORK_STATE")...)
	cleanDEX := append([]byte{'d', 'e', 'x', '\n', '0', '3', '5', 0x00, 0x00},
		[]byte("Landroid/app/Activity;\x00onCreate\x00")...)
	cleanAPK := buildTestAPK(t, cleanAXML, cleanDEX)
	if clean := Analyze(cleanAPK, Options{}); clean.Detected() {
		t.Fatalf("benign APK flagged: %+v", clean.Findings)
	}
}
