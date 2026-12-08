package tradecraft

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
)

// Binary format detectors for file types not handled by PE/ELF/Mach-O static
// structure or text-only script passes:
//
//   - Android DEX bytecode (dex\n035..041): dynamic code loading
//     (DexClassLoader / InMemoryDexClassLoader) and banking-trojan / spyware
//     API clusters (AccessibilityService + SMS/overlay/device-admin).
//   - Microsoft OneNote (.one) containers carrying embedded PE, LNK, HTA, or
//     script droppers.
//   - WebAssembly (.wasm) binaries carrying cryptomining kernels or JS eval
//     bridge imports.

const (
	classDEXDynamicLoad = "tradecraft.android.dex-dynamic-loader"
	classDEXSpyware     = "tradecraft.android.dex-spyware-profile"
	classOneNoteDropper = "tradecraft.onenote.embedded-payload"
	classWASMAbuse      = "tradecraft.wasm.miner-or-loader"
)

func init() {
	catalog[classDEXDynamicLoad] = catalogEntry{8, "T1620", "Android DEX bytecode combines dynamic DexClassLoader/InMemoryDexClassLoader with external loading or shell execution"}
	catalog[classDEXSpyware] = catalogEntry{8, "T1056.001", "Android DEX bytecode combines AccessibilityService/DeviceAdmin control with SMS interception, notification harvesting, or overlay abuse"}
	catalog[classOneNoteDropper] = catalogEntry{8, "T1204.002", "Microsoft OneNote document embeds an executable (PE), shortcut (LNK), or script dropper payload"}
	catalog[classWASMAbuse] = catalogEntry{8, "T1496", "WebAssembly binary contains cryptominer kernels (CryptoNight/RandomX/CoinHive) or dynamic JS eval bridge imports"}
}

// oneNoteMagic is the 16-byte GUID header of Microsoft OneNote (.one) files.
var oneNoteMagic = []byte{0xE4, 0x52, 0x5C, 0x7B, 0x8C, 0xD8, 0xA7, 0x4D, 0xAE, 0xB1, 0x53, 0x78, 0xD0, 0x29, 0x96, 0xD3}

// lnkMagic is the 8-byte header of a Windows Shell Link (.lnk) file.
var lnkMagic = []byte{0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00}

func (w *walker) scanBinaryFormats(data []byte, origin string) {
	if len(data) < 8 {
		return
	}
	switch {
	case len(data) >= 8 && bytes.Equal(data[:4], []byte("dex\n")) && data[7] == 0:
		w.scanDEXBytes(data, origin)
	case len(data) >= 16 && bytes.Equal(data[:16], oneNoteMagic):
		w.scanOneNoteBytes(data, origin)
	case len(data) >= 8 && bytes.Equal(data[:8], []byte{0x00, 'a', 's', 'm', 0x01, 0x00, 0x00, 0x00}):
		w.scanWASMBytes(data, origin)
	}
}

// scanDEXBytes inspects an Android Dalvik Executable (DEX) bounded to 8 MiB.
func (w *walker) scanDEXBytes(data []byte, origin string) {
	head := data
	if len(head) > 8<<20 {
		head = head[:8<<20]
	}
	has := func(s string) bool { return bytes.Contains(head, []byte(s)) }

	// 1. Dynamic DEX loading paired with external storage / network / shell exec.
	dynLoader := has("DexClassLoader") || has("InMemoryDexClassLoader")
	if dynLoader {
		var triggers []string
		for _, ind := range []string{"/sdcard", "/data/local/tmp", "getAssets", "HttpURLConnection", "Ljava/lang/Runtime;->exec", "loadDex"} {
			if has(ind) {
				triggers = append(triggers, ind)
			}
		}
		if len(triggers) >= 1 {
			w.add(classDEXDynamicLoad, catalog[classDEXDynamicLoad], origin,
				"DEX dynamic loader + "+strings.Join(triggers, ", "))
		}
	}

	// 2. Banking trojan / spyware API cluster: AccessibilityService + global
	//    input control paired with SMS, notification listening, or overlays; OR
	//    SMS interception + abortBroadcast + sending SMS silently.
	hasA11y := has("AccessibilityService") && (has("performGlobalAction") || has("ACTION_CLICK") || has("getRootInActiveWindow"))
	hasSMSIntercept := (has("SMS_RECEIVED") || has("SmsMessage")) && (has("SmsManager") || has("sendTextMessage") || has("abortBroadcast"))
	hasNotify := has("NotificationListenerService")
	hasOverlay := has("SYSTEM_ALERT_WINDOW") || has("TYPE_APPLICATION_OVERLAY")
	hasAdmin := has("DeviceAdminReceiver") || has("lockNow") || has("wipeData")

	if hasA11y && (hasSMSIntercept || hasNotify || hasOverlay || hasAdmin) {
		var traits []string
		traits = append(traits, "AccessibilityService")
		if hasSMSIntercept {
			traits = append(traits, "SMS")
		}
		if hasNotify {
			traits = append(traits, "NotificationListener")
		}
		if hasOverlay {
			traits = append(traits, "Overlay")
		}
		if hasAdmin {
			traits = append(traits, "DeviceAdmin")
		}
		w.add(classDEXSpyware, catalog[classDEXSpyware], origin, strings.Join(traits, " + "))
		return
	}
	if hasSMSIntercept && has("abortBroadcast") && has("sendTextMessage") {
		w.add(classDEXSpyware, catalog[classDEXSpyware], origin, "SMS_RECEIVED + abortBroadcast + sendTextMessage")
	}
}

// scanOneNoteBytes inspects a Microsoft OneNote (.one) document for embedded
// executable (PE), shortcut (LNK), or script droppers.
func (w *walker) scanOneNoteBytes(data []byte, origin string) {
	head := data
	if len(head) > 16<<20 {
		head = head[:16<<20]
	}
	// Embedded Windows PE executable: MZ header with valid e_lfanew pointing to PE\0\0.
	off := 16
	for off < len(head)-64 {
		i := bytes.Index(head[off:], []byte{'M', 'Z'})
		if i < 0 {
			break
		}
		at := off + i
		off = at + 2
		if at+64 <= len(head) {
			peOffU := binary.LittleEndian.Uint32(head[at+0x3c : at+0x40])
			if peOffU >= 0x40 && peOffU < 0x1000 && at+int(peOffU)+4 <= len(head) &&
				bytes.Equal(head[at+int(peOffU):at+int(peOffU)+4], []byte{'P', 'E', 0, 0}) {
				w.add(classOneNoteDropper, catalog[classOneNoteDropper], origin,
					fmt.Sprintf("embedded PE executable at 0x%x", at))
				return
			}
		}
	}
	// Embedded LNK shortcut.
	if at := bytes.Index(head[16:], lnkMagic); at >= 0 {
		w.add(classOneNoteDropper, catalog[classOneNoteDropper], origin,
			fmt.Sprintf("embedded Windows LNK shortcut at 0x%x", at+16))
		return
	}
	// Embedded script/HTA dropper payload.
	lower := bytes.ToLower(head[16:])
	for _, marker := range []string{"<hta:application", "wscript.shell", "powershell -enc", "powershell.exe -", "mshta http", "cmd.exe /c"} {
		if bytes.Contains(lower, []byte(marker)) {
			w.add(classOneNoteDropper, catalog[classOneNoteDropper], origin,
				"embedded script payload: "+marker)
			return
		}
	}
}

// scanWASMBytes inspects WebAssembly binaries for cryptominer kernels or
// dynamic JS eval bridges.
func (w *walker) scanWASMBytes(data []byte, origin string) {
	head := data
	if len(head) > 4<<20 {
		head = head[:4<<20]
	}
	lower := bytes.ToLower(head)
	minerHits := 0
	var matched []string
	for _, kw := range []string{"cryptonight", "coinhive", "randomx", "monero", "stratum+tcp", "cn_slow_hash", "hash_variant"} {
		if bytes.Contains(lower, []byte(kw)) {
			minerHits++
			matched = append(matched, kw)
		}
	}
	if minerHits >= 1 {
		w.add(classWASMAbuse, catalog[classWASMAbuse], origin,
			"WASM cryptominer indicators: "+strings.Join(matched, ", "))
		return
	}
	if bytes.Contains(head, []byte("eval")) && bytes.Contains(head, []byte("fromCharCode")) && bytes.Contains(head, []byte("atob")) {
		w.add(classWASMAbuse, catalog[classWASMAbuse], origin, "WASM obfuscated JS eval bridge")
	}
}
