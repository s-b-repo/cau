package hwanchor

import (
	"encoding/json"
	"sort"
	"strings"
	"time"
)

func newEmptySnapshot(source string, now func() time.Time) *Snapshot {
	if now == nil {
		now = time.Now
	}
	return &Snapshot{
		Schema:            SchemaVersion,
		CapturedAt:        now().UTC().Format(time.RFC3339),
		Sysfs:             source,
		DMI:               make(map[string]Field, len(DMIFields)),
		Interfaces:        []Interface{},
		VirtualInterfaces: []VirtualInterface{},
		Unverifiable:      []Unverifiable{},
	}
}

func fieldFromNativeValue(name, raw, absentReason string) Field {
	v := strings.TrimSpace(raw)
	if v == "" {
		return Field{State: StateAbsent, Reason: absentReason}
	}
	if name == "product_uuid" {
		v = strings.ToLower(v)
	}
	if isPlaceholder(v) {
		return Field{State: StatePlaceholder, Value: v, Reason: "well-known placeholder value, not an identity"}
	}
	return Field{State: StateOK, Value: v}
}

func normalizeMAC(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.ReplaceAll(s, "-", ":")
	return s
}

// ── Windows WMI hardware identity ───────────────────────────────────────────

type windowsHWPayload struct {
	DMI map[string]string `json:"dmi"`
	NIC []struct {
		Name     string `json:"name"`
		MAC      string `json:"mac"`
		Physical bool   `json:"physical"`
	} `json:"nics"`
	TPM struct {
		Present bool   `json:"present"`
		Ready   bool   `json:"ready"`
		Version string `json:"version"`
		Error   string `json:"error"`
	} `json:"tpm"`
}

func parseWindowsHardware(data []byte, now func() time.Time) (*Snapshot, error) {
	var raw windowsHWPayload
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	snap := newEmptySnapshot("windows-wmi", now)
	for _, name := range DMIFields {
		f := fieldFromNativeValue(name, raw.DMI[name], "not reported by Windows SMBIOS/WMI")
		snap.DMI[name] = f
		snap.unverified("dmi."+name, f)
	}

	sort.Slice(raw.NIC, func(i, j int) bool { return raw.NIC[i].Name < raw.NIC[j].Name })
	for _, nic := range raw.NIC {
		if nic.Name == "" {
			continue
		}
		if !nic.Physical {
			snap.VirtualInterfaces = append(snap.VirtualInterfaces, VirtualInterface{Name: nic.Name, Why: "non-physical Windows adapter"})
			continue
		}
		addr := macField(Field{State: StateOK, Value: normalizeMAC(nic.MAC)})
		perm := addr
		iface := Interface{
			Name:             nic.Name,
			Address:          addr,
			AssignType:       Field{State: StateAbsent, Reason: "Windows WMI reports configured MAC without addr_assign_type"},
			Assignment:       "unknown",
			PermanentAddress: perm,
		}
		snap.Interfaces = append(snap.Interfaces, iface)
		snap.unverified("net."+nic.Name+".permanent_address", perm)
	}

	t := TPM{PCRBank: "sha256", PCRs: []PCR{}, Quote: Quote{Status: QuoteNotCaptured, Reason: "a signed TPM2_Quote requires TBS attestation access; this read-only scan reports presence and version only"}}
	if raw.TPM.Present {
		t.State = StateOK
		maj := strings.TrimSpace(raw.TPM.Version)
		if i := strings.IndexByte(maj, '.'); i > 0 {
			maj = maj[:i]
		}
		if maj == "1" || maj == "2" {
			t.VersionMajor = Field{State: StateOK, Value: maj}
		} else {
			t.VersionMajor = Field{State: StateUnreadable, Reason: "TPM version unavailable without elevation"}
		}
		snap.unverified("tpm.version_major", t.VersionMajor)
		snap.unverified("tpm.pcr-sha256", Field{State: StateAbsent, Reason: "Windows TPM PCR bank requires elevated TBS query"})
	} else if raw.TPM.Error != "" {
		t.State = StateUnreadable
		t.Reason = raw.TPM.Error
		t.VersionMajor = Field{State: StateUnreadable}
		snap.unverified("tpm", Field{State: t.State, Reason: t.Reason})
	} else {
		t.State = StateAbsent
		t.Reason = "Windows reports no TPM present"
		t.VersionMajor = Field{State: StateAbsent}
		snap.unverified("tpm", Field{State: t.State, Reason: t.Reason})
	}
	snap.TPM = t
	snap.Unverifiable = append(snap.Unverifiable, Unverifiable{Anchor: "tpm.quote", State: StateNotCaptured, Reason: t.Quote.Reason})

	snap.RNG = RNG{State: StateOK, Current: "windows-cng-bcrypt", Available: []string{"windows-cng-bcrypt"}}
	return snap, nil
}

// ── macOS IORegistry / networksetup hardware identity ───────────────────────

func parseMacHardware(ioregOut, hwPortsOut string, now func() time.Time) *Snapshot {
	snap := newEmptySnapshot("macos-ioreg", now)
	vals := map[string]string{
		"sys_vendor": "Apple Inc.",
	}
	for line := range strings.Lines(ioregOut) {
		line = strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(line), "|"))
		extractQuoted := func(key string) (string, bool) {
			prefix := `"` + key + `" = `
			rest, ok := strings.CutPrefix(line, prefix)
			if !ok {
				return "", false
			}
			rest = strings.TrimSpace(rest)
			if strings.HasPrefix(rest, `"`) && strings.HasSuffix(rest, `"`) && len(rest) >= 2 {
				return rest[1 : len(rest)-1], true
			}
			if strings.HasPrefix(rest, `<"`) && strings.HasSuffix(rest, `">`) && len(rest) >= 4 {
				return strings.TrimRight(rest[2:len(rest)-2], "\x00"), true
			}
			return "", false
		}
		if v, ok := extractQuoted("IOPlatformUUID"); ok {
			vals["product_uuid"] = v
		} else if v, ok := extractQuoted("IOPlatformSerialNumber"); ok {
			vals["product_serial"] = v
		} else if v, ok := extractQuoted("model"); ok {
			vals["product_name"] = v
		} else if v, ok := extractQuoted("board-id"); ok {
			vals["board_name"] = v
		} else if v, ok := extractQuoted("manufacturer"); ok {
			vals["sys_vendor"] = v
		}
	}
	for _, name := range DMIFields {
		f := fieldFromNativeValue(name, vals[name], "not exposed by macOS IOPlatformExpertDevice")
		snap.DMI[name] = f
		snap.unverified("dmi."+name, f)
	}

	// Parse `networksetup -listallhardwareports` blocks:
	//   Hardware Port: Wi-Fi
	//   Device: en0
	//   Ethernet Address: aa:bb:cc:dd:ee:ff
	var curDev, curMAC string
	flush := func() {
		if curDev == "" {
			return
		}
		mac := normalizeMAC(curMAC)
		addr := macField(Field{State: StateOK, Value: mac})
		if mac == "" || mac == "n/a" || mac == "(null)" {
			addr = Field{State: StateAbsent, Reason: "no Ethernet address reported"}
		}
		iface := Interface{
			Name:             curDev,
			Address:          addr,
			AssignType:       Field{State: StateAbsent, Reason: "macOS networksetup does not expose addr_assign_type"},
			Assignment:       "unknown",
			PermanentAddress: addr,
		}
		snap.Interfaces = append(snap.Interfaces, iface)
		snap.unverified("net."+curDev+".permanent_address", addr)
		curDev, curMAC = "", ""
	}
	for line := range strings.Lines(hwPortsOut) {
		line = strings.TrimSpace(line)
		if line == "" {
			flush()
			continue
		}
		if v, ok := strings.CutPrefix(line, "Device:"); ok {
			curDev = strings.TrimSpace(v)
		} else if v, ok := strings.CutPrefix(line, "Ethernet Address:"); ok {
			curMAC = strings.TrimSpace(v)
		}
	}
	flush()
	sort.Slice(snap.Interfaces, func(i, j int) bool { return snap.Interfaces[i].Name < snap.Interfaces[j].Name })

	snap.TPM = TPM{
		State:        StateAbsent,
		Reason:       "macOS uses Secure Enclave rather than a discrete sysfs TPM",
		VersionMajor: Field{State: StateAbsent},
		PCRBank:      "sha256",
		PCRs:         []PCR{},
		Quote:        Quote{Status: QuoteNotCaptured, Reason: "macOS does not expose discrete TPM2 PCRs"},
	}
	snap.unverified("tpm", Field{State: StateAbsent, Reason: snap.TPM.Reason})
	snap.Unverifiable = append(snap.Unverifiable, Unverifiable{Anchor: "tpm.quote", State: StateNotCaptured, Reason: snap.TPM.Quote.Reason})
	snap.RNG = RNG{State: StateOK, Current: "macos-csprng", Available: []string{"macos-csprng"}}
	return snap
}

// ── Android getprop hardware identity overlay ───────────────────────────────

func overlayAndroidHardware(snap *Snapshot, props map[string]string) {
	mapping := map[string][]string{
		"sys_vendor":     {"ro.product.manufacturer", "ro.product.brand"},
		"product_name":   {"ro.product.model", "ro.product.device"},
		"product_serial": {"ro.serialno", "ro.boot.serialno"},
		"board_vendor":   {"ro.product.manufacturer"},
		"board_name":     {"ro.product.board", "ro.hardware"},
		"bios_vendor":    {"ro.product.manufacturer"},
		"bios_version":   {"ro.bootloader", "ro.build.display.id"},
		"bios_date":      {"ro.build.date"},
	}
	for dmiKey, propKeys := range mapping {
		if existing, ok := snap.DMI[dmiKey]; ok && existing.State == StateOK {
			continue
		}
		var val string
		for _, pk := range propKeys {
			if v := strings.TrimSpace(props[pk]); v != "" {
				val = v
				break
			}
		}
		if val == "" {
			continue
		}
		f := fieldFromNativeValue(dmiKey, val, "not exposed by Android getprop")
		snap.DMI[dmiKey] = f
	}
	// Recompute Unverifiable for DMI fields after overlay.
	filtered := snap.Unverifiable[:0]
	for _, u := range snap.Unverifiable {
		if strings.HasPrefix(u.Anchor, "dmi.") {
			continue
		}
		filtered = append(filtered, u)
	}
	snap.Unverifiable = filtered
	for _, name := range DMIFields {
		snap.unverified("dmi."+name, snap.DMI[name])
	}
}
