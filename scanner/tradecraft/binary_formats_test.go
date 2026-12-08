package tradecraft

import (
	"encoding/binary"
	"testing"
)

func TestBinaryFormatDetectors(t *testing.T) {
	// 1. Android DEX with dynamic class loader + external /sdcard path.
	dexLoader := append([]byte{'d', 'e', 'x', '\n', '0', '3', '5', 0x00, 0x00},
		[]byte("Ldalvik/system/DexClassLoader;\x00/sdcard/Download/stage2.dex\x00")...)
	if res := Analyze(dexLoader, Options{}); !res.Detected() || res.Findings[0].Class != classDEXDynamicLoad {
		t.Fatalf("DEX dynamic loader missed: %+v", res)
	}

	// 2. Android DEX banking trojan profile (Accessibility + SMS + Overlay).
	dexTrojan := append([]byte{'d', 'e', 'x', '\n', '0', '3', '9', 0x00, 0x00},
		[]byte("Landroid/accessibilityservice/AccessibilityService;\x00performGlobalAction\x00SMS_RECEIVED\x00SmsManager\x00SYSTEM_ALERT_WINDOW\x00")...)
	if res := Analyze(dexTrojan, Options{}); !res.Detected() || res.Findings[0].Class != classDEXSpyware {
		t.Fatalf("DEX spyware profile missed: %+v", res)
	}

	// Clean Android DEX (ordinary UI activity, no dangerous cluster).
	dexClean := append([]byte{'d', 'e', 'x', '\n', '0', '3', '5', 0x00, 0x00},
		[]byte("Landroid/app/Activity;\x00onCreate\x00Hello World\x00")...)
	if res := Analyze(dexClean, Options{}); res.Detected() {
		t.Fatalf("clean DEX flagged: %+v", res)
	}

	// 3. OneNote with embedded PE executable.
	peStub := make([]byte, 0x80)
	peStub[0], peStub[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(peStub[0x3c:0x40], 0x40)
	copy(peStub[0x40:0x44], []byte{'P', 'E', 0, 0})
	onePE := append(append([]byte(nil), oneNoteMagic...), make([]byte, 32)...)
	onePE = append(onePE, peStub...)
	if res := Analyze(onePE, Options{}); !res.Detected() || res.Findings[0].Class != classOneNoteDropper {
		t.Fatalf("OneNote embedded PE missed: %+v", res)
	}

	// OneNote with embedded LNK shortcut.
	oneLNK := append(append([]byte(nil), oneNoteMagic...), make([]byte, 16)...)
	oneLNK = append(oneLNK, lnkMagic...)
	if res := Analyze(oneLNK, Options{}); !res.Detected() || res.Findings[0].Class != classOneNoteDropper {
		t.Fatalf("OneNote embedded LNK missed: %+v", res)
	}

	// Clean OneNote with plain notes only.
	oneClean := append(append([]byte(nil), oneNoteMagic...), []byte("Meeting notes for Q4 roadmap\x00")...)
	if res := Analyze(oneClean, Options{}); res.Detected() {
		t.Fatalf("clean OneNote flagged: %+v", res)
	}

	// 4. WebAssembly cryptominer.
	wasmMiner := append([]byte{0x00, 'a', 's', 'm', 0x01, 0x00, 0x00, 0x00},
		[]byte("\x00\x14\x04namecn_slow_hash\x00cryptonight")...)
	if res := Analyze(wasmMiner, Options{}); !res.Detected() || res.Findings[0].Class != classWASMAbuse {
		t.Fatalf("WASM miner missed: %+v", res)
	}

	// Clean WebAssembly module.
	wasmClean := append([]byte{0x00, 'a', 's', 'm', 0x01, 0x00, 0x00, 0x00},
		[]byte("\x01\x04\x01\x60\x00\x00\x00add_numbers")...)
	if res := Analyze(wasmClean, Options{}); res.Detected() {
		t.Fatalf("clean WASM flagged: %+v", res)
	}
}
