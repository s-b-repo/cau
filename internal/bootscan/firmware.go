package bootscan

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/s-b-repo/cau/internal/safefs"
)

// Firmware inventory from sysfs: ACPI tables (WPBT), PCI option ROMs and the
// EFI System Resource Table. Inventory, with one low-weight finding; the
// point is that these are listed at all, so a change between two scans is
// visible to whoever diffs the JSON.

const (
	maxPCIDevices  = 4096
	maxESRTEntries = 256
	maxACPITables  = 512
)

// FirmwareReport is the sysfs firmware inventory.
type FirmwareReport struct {
	// ACPITables are the table signatures the firmware publishes.
	ACPITables []string `json:"acpi_tables,omitempty"`
	// WPBT describes the Windows Platform Binary Table, when present.
	WPBT *WPBTInfo `json:"wpbt,omitempty"`
	// OptionROMs are PCI devices exposing an expansion ROM.
	OptionROMs []OptionROM `json:"option_roms,omitempty"`
	// ESRT lists the firmware components the platform can update.
	ESRT []ESRTEntry `json:"esrt,omitempty"`
	// ACPIRead, PCIRead and ESRTRead say whether each inventory above is
	// complete for this run. False means "not read, or only partly": an
	// empty list is then not a statement that the firmware publishes nothing.
	// The ESRT attributes are readable by root only, so an unprivileged run
	// lists the entries and reads none of them.
	ACPIRead bool `json:"acpi_read"`
	PCIRead  bool `json:"pci_read"`
	ESRTRead bool `json:"esrt_read"`
}

// WPBTInfo is what could be read of the WPBT table.
type WPBTInfo struct {
	// Readable is false when the table exists but its content needs root.
	Readable    bool   `json:"readable"`
	HandoffSize uint32 `json:"handoff_size,omitempty"`
}

// OptionROM is one PCI device with an expansion ROM.
type OptionROM struct {
	Address string `json:"address"`
	Vendor  string `json:"vendor,omitempty"`
	Device  string `json:"device,omitempty"`
	Class   string `json:"class,omitempty"`
	// Size is the ROM resource size sysfs reports. The contents are not
	// read: sysfs only maps a ROM after a write to the file, and this scan
	// does not write.
	Size int64 `json:"size"`
}

// ESRTEntry is one firmware resource.
type ESRTEntry struct {
	Class             string `json:"fw_class"`
	Type              string `json:"fw_type,omitempty"`
	Version           string `json:"fw_version,omitempty"`
	LastAttempt       string `json:"last_attempt_version,omitempty"`
	LastAttemptStatus string `json:"last_attempt_status,omitempty"`
}

// sysText reads a small sysfs attribute as trimmed text. The read is of a
// regular file only and cannot block on a FIFO. Empty means "not read":
// absent, unreadable, not a regular file or over 4096 bytes.
func sysText(path string) string {
	text, _ := sysTextRooted(nil, path)
	return text
}

// sysTextRooted is sysText under a granted root: the path is
// containment-resolved first, so a planted symlink to a file outside the
// sysfs tree is never read (escaped reports that refusal, so the caller can
// say so in a note and mark the inventory incomplete). In-root symlinks —
// real sysfs's bus/pci/devices links — resolve normally.
func sysTextRooted(root *fsRoot, path string) (string, bool) {
	if root != nil {
		real, err := root.resolve(path)
		if err != nil {
			return "", isEscape(err)
		}
		path = real
	}
	raw, err := safefs.ReadFile(path, 4096)
	if err != nil { // audit:ok empty is this function's "not read"; every caller treats it as unknown (ESRT counts it and says so in a note, Compare never compares it), never as a value
		return "", false
	}
	return strings.TrimSpace(string(raw)), false
}

// ScanFirmware inventories the firmware surfaces sysfs exposes under root
// (normally /sys).
func ScanFirmware(root string) (*FirmwareReport, []Finding, []string) {
	rep := &FirmwareReport{}
	var out []Finding
	var notes []string
	seen := false
	ctl, ctlErr := resolveRoot(root)
	if ctlErr != nil {
		return nil, nil, []string{"no firmware inventory under " + root + ": ACPI tables, PCI devices and the ESRT are all absent or unreadable"}
	}
	escaped := 0
	text := func(path string) string {
		v, esc := sysTextRooted(ctl, path)
		if esc {
			escaped++
			notes = append(notes, fmt.Sprintf("%s resolves outside %s; not read", path, root))
		}
		return v
	}

	// ── ACPI tables ──
	tables := filepath.Join(root, "firmware", "acpi", "tables")
	tablesReal, tablesErr := ctl.resolve(tables)
	if isEscape(tablesErr) {
		notes = append(notes, fmt.Sprintf("%s resolves outside %s; not read", tables, root))
		escaped++
	}
	if entries, err := os.ReadDir(tablesReal); tablesErr == nil && err == nil {
		seen = true
		rep.ACPIRead = true
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			if len(rep.ACPITables) >= maxACPITables {
				if rep.ACPIRead {
					notes = append(notes, fmt.Sprintf("more than %d ACPI tables; the rest were not listed", maxACPITables))
				}
				rep.ACPIRead = false
				continue
			}
			rep.ACPITables = append(rep.ACPITables, e.Name())
		}
		sort.Strings(rep.ACPITables)
		for _, name := range rep.ACPITables {
			if name != "WPBT" {
				continue
			}
			rep.WPBT = &WPBTInfo{}
			evidence := "the table content needs root to read"
			// ACPI header (36 bytes), then the handoff size the firmware
			// declares for the binary it wants run.
			wpbtReal, werr := ctl.resolve(filepath.Join(tables, name))
			if isEscape(werr) {
				notes = append(notes, fmt.Sprintf("%s resolves outside %s; not read", filepath.Join(tables, name), root))
				escaped++
				rep.ACPIRead = false
			}
			if raw, rerr := safefs.ReadFile(wpbtReal, 1<<20); werr == nil && rerr == nil && len(raw) >= 40 {
				rep.WPBT.Readable = true
				rep.WPBT.HandoffSize = binary.LittleEndian.Uint32(raw[36:40])
				evidence = fmt.Sprintf("declared platform binary size %d bytes", rep.WPBT.HandoffSize)
			}
			out = append(out, finding("acpi.wpbt-present", "WPBT",
				"the firmware publishes a WPBT table, which has Windows run a firmware-supplied binary at every boot (inert under Linux; it matters on a host that also boots Windows)",
				evidence))
		}
	}

	// ── PCI option ROMs ──
	escapedBefore := escaped
	devices := filepath.Join(root, "bus", "pci", "devices")
	devicesReal, devicesErr := ctl.resolve(devices)
	if isEscape(devicesErr) {
		notes = append(notes, fmt.Sprintf("%s resolves outside %s; not read", devices, root))
		escaped++
	}
	if entries, err := os.ReadDir(devicesReal); devicesErr == nil && err == nil {
		seen = true
		rep.PCIRead = true
		for i, e := range entries {
			if i >= maxPCIDevices {
				notes = append(notes, fmt.Sprintf("more than %d PCI devices; the rest were not inventoried", maxPCIDevices))
				rep.PCIRead = false
				break
			}
			dev := filepath.Join(devices, e.Name())
			_, derr := ctl.resolve(dev)
			if derr != nil || isEscape(derr) {
				if isEscape(derr) {
					notes = append(notes, fmt.Sprintf("%s resolves outside %s; not read", dev, root))
					escaped++
					rep.PCIRead = false
				}
				continue
			}
			romReal, rerr := ctl.resolve(filepath.Join(dev, "rom"))
			if rerr != nil {
				if isEscape(rerr) {
					notes = append(notes, fmt.Sprintf("%s resolves outside %s; not read", filepath.Join(dev, "rom"), root))
					escaped++
					rep.PCIRead = false
				}
				continue
			}
			fi, err := os.Stat(romReal) // stat only: never opened
			if err != nil {
				continue
			}
			rep.OptionROMs = append(rep.OptionROMs, OptionROM{
				Address: e.Name(), Size: fi.Size(),
				Vendor: text(filepath.Join(dev, "vendor")),
				Device: text(filepath.Join(dev, "device")),
				Class:  text(filepath.Join(dev, "class")),
			})
		}
		if escaped > escapedBefore {
			rep.PCIRead = false
		}
		if n := len(rep.OptionROMs); n > 0 {
			var addrs []string
			for _, r := range rep.OptionROMs {
				addrs = append(addrs, r.Address)
			}
			out = append(out, finding("pci.option-rom", "",
				fmt.Sprintf("%d PCI device(s) expose an option ROM; contents are not read", n),
				strings.Join(firstN(addrs, 8), ", ")))
		}
	}

	// ── EFI System Resource Table ──
	escapedBefore = escaped
	esrt := filepath.Join(root, "firmware", "efi", "esrt", "entries")
	esrtReal, esrtErr := ctl.resolve(esrt)
	if isEscape(esrtErr) {
		notes = append(notes, fmt.Sprintf("%s resolves outside %s; not read", esrt, root))
		escaped++
	}
	if entries, err := os.ReadDir(esrtReal); esrtErr == nil && err == nil {
		seen = true
		rep.ESRTRead = true
		unread := 0
		for i, e := range entries {
			if i >= maxESRTEntries {
				notes = append(notes, fmt.Sprintf("more than %d firmware resource entries; the rest were not read", maxESRTEntries))
				rep.ESRTRead = false
				break
			}
			dir := filepath.Join(esrt, e.Name())
			ent := ESRTEntry{
				Class:             text(filepath.Join(dir, "fw_class")),
				Type:              text(filepath.Join(dir, "fw_type")),
				Version:           text(filepath.Join(dir, "fw_version")),
				LastAttempt:       text(filepath.Join(dir, "last_attempt_version")),
				LastAttemptStatus: text(filepath.Join(dir, "last_attempt_status")),
			}
			if ent.Class == "" {
				unread++
				continue
			}
			rep.ESRT = append(rep.ESRT, ent)
			if ent.LastAttemptStatus != "" && ent.LastAttemptStatus != "0" {
				out = append(out, finding("esrt.last-attempt-failed", ent.Class,
					"the last firmware update attempt for this component did not succeed",
					"last_attempt_status "+ent.LastAttemptStatus+", attempted version "+ent.LastAttempt))
			}
		}
		if unread > 0 {
			rep.ESRTRead = false
			notes = append(notes, fmt.Sprintf("%d firmware resource entries could not be read (their attributes are readable by root only)", unread))
		}
		if escaped > escapedBefore {
			rep.ESRTRead = false
		}
	}

	if !seen {
		if len(notes) > 0 {
			return nil, nil, append(notes, "no firmware inventory under "+root+": ACPI tables, PCI devices and the ESRT are all absent or unreadable")
		}
		return nil, nil, []string{"no firmware inventory under " + root + ": ACPI tables, PCI devices and the ESRT are all absent or unreadable"}
	}
	return rep, out, notes
}
