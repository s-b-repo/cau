package hwanchor

import (
	"testing"
	"time"
)

func TestParseWindowsHardware(t *testing.T) {
	fixed := func() time.Time { return time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC) }
	raw := []byte(`{
		"dmi": {
			"sys_vendor": "LENOVO",
			"product_name": "ThinkPad X1",
			"product_uuid": "A1B2C3D4-E5F6-4789-ABCD-0123456789AB",
			"product_serial": "PF123456",
			"board_vendor": "LENOVO",
			"board_name": "20XW003GUS",
			"board_serial": "Default string",
			"bios_vendor": "LENOVO",
			"bios_version": "N32ET91W",
			"bios_date": "2026-04-01"
		},
		"nics": [
			{"name": "Ethernet", "mac": "AA-BB-CC-DD-EE-FF", "physical": true},
			{"name": "vEthernet (WSL)", "mac": "00-15-5D-01-02-03", "physical": false}
		],
		"tpm": {"present": true, "ready": true, "version": "2.0"}
	}`)
	snap, err := parseWindowsHardware(raw, fixed)
	if err != nil {
		t.Fatal(err)
	}
	if snap.DMI["product_uuid"].Value != "a1b2c3d4-e5f6-4789-abcd-0123456789ab" || !snap.DMI["product_uuid"].OK() {
		t.Errorf("unexpected product_uuid: %+v", snap.DMI["product_uuid"])
	}
	if snap.DMI["board_serial"].State != StatePlaceholder {
		t.Errorf("placeholder not detected: %+v", snap.DMI["board_serial"])
	}
	if len(snap.Interfaces) != 1 || snap.Interfaces[0].Address.Value != "aa:bb:cc:dd:ee:ff" {
		t.Errorf("unexpected interfaces: %+v", snap.Interfaces)
	}
	if len(snap.VirtualInterfaces) != 1 || snap.TPM.State != StateOK || snap.TPM.VersionMajor.Value != "2" {
		t.Errorf("unexpected virtual/tpm: virt=%+v tpm=%+v", snap.VirtualInterfaces, snap.TPM)
	}
	// Verify Redact + Compare round-trip works identically on Windows snapshots.
	redacted := Redact(snap)
	if !redacted.Redacted || redacted.DMI["product_serial"].Value == "PF123456" {
		t.Errorf("redaction failed: %+v", redacted.DMI["product_serial"])
	}
	diffs, err := Compare(redacted, redacted)
	if err != nil || len(diffs) != 0 {
		t.Errorf("self-compare failed: diffs=%+v err=%v", diffs, err)
	}
}

func TestParseMacHardware(t *testing.T) {
	fixed := func() time.Time { return time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC) }
	ioreg := `+-o Root  <class IORegistryEntry>
  | "IOPlatformUUID" = "11223344-5566-7788-99AA-BBCCDDEEFF00"
  | "IOPlatformSerialNumber" = "C02Z1234MD6R"
  | "model" = <"Mac15,6">
  | "board-id" = <"Mac-AABBCC">
`
	ports := `Hardware Port: Wi-Fi
Device: en0
Ethernet Address: 14:7d:da:11:22:33

Hardware Port: Thunderbolt Bridge
Device: bridge0
Ethernet Address: N/A
`
	snap := parseMacHardware(ioreg, ports, fixed)
	if snap.DMI["sys_vendor"].Value != "Apple Inc." || snap.DMI["product_name"].Value != "Mac15,6" ||
		snap.DMI["product_uuid"].Value != "11223344-5566-7788-99aa-bbccddeeff00" || snap.DMI["product_serial"].Value != "C02Z1234MD6R" {
		t.Errorf("unexpected mac DMI: %+v", snap.DMI)
	}
	if len(snap.Interfaces) != 2 || snap.Interfaces[1].Name != "en0" || snap.Interfaces[1].Address.Value != "14:7d:da:11:22:33" {
		t.Errorf("unexpected mac interfaces: %+v", snap.Interfaces)
	}
}

func TestOverlayAndroidHardware(t *testing.T) {
	snap := newEmptySnapshot("android-properties", nil)
	for _, k := range DMIFields {
		snap.DMI[k] = Field{State: StateAbsent, Reason: "no DMI on devicetree"}
		snap.unverified("dmi."+k, snap.DMI[k])
	}
	overlayAndroidHardware(snap, map[string]string{
		"ro.product.manufacturer": "Google",
		"ro.product.model":        "Pixel 9",
		"ro.serialno":             "4815162342",
		"ro.product.board":        "tokay",
		"ro.bootloader":           "caiman-15.1",
	})
	if snap.DMI["sys_vendor"].Value != "Google" || snap.DMI["product_name"].Value != "Pixel 9" || snap.DMI["product_serial"].Value != "4815162342" {
		t.Errorf("unexpected android overlay: %+v", snap.DMI)
	}
	for _, u := range snap.Unverifiable {
		if u.Anchor == "dmi.product_name" || u.Anchor == "dmi.product_serial" {
			t.Errorf("verified Android field still listed unverifiable: %+v", u)
		}
	}
}
