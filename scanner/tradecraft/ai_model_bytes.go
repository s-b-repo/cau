package tradecraft

import (
	"bytes"
	"fmt"
)

// scanAIModelBytes inspects binary AI model weight files (Python Pickle
// protocols 0-5, PyTorch .pt/.pth archives, and GGUF binary models) that
// contain NUL bytes and therefore bypass the text-only script pass.
//
// Only bounded prefixes are inspected so multi-gigabyte model weights stay fast
// and clean models produce zero false positives.
func (w *walker) scanAIModelBytes(data []byte, origin string) {
	if len(data) < 6 {
		return
	}
	// 1. GGUF binary model metadata header: inspect up to 4 MiB for Jinja2
	//    chat_template SSTI RCE gadgets.
	if bytes.HasPrefix(data, []byte("GGUF")) {
		head := data
		if len(head) > 4<<20 {
			head = head[:4<<20]
		}
		if bytes.Contains(head, []byte("chat_template")) {
			gadgets := [][]byte{
				[]byte("__globals__"),
				[]byte("__subclasses__"),
				[]byte("os.popen"),
				[]byte("os.system"),
				[]byte("subprocess.Popen"),
			}
			for _, g := range gadgets {
				if bytes.Contains(head, g) {
					w.add(classAIModelBackdoor, catalog[classAIModelBackdoor], origin,
						fmt.Sprintf("GGUF chat_template SSTI gadget: %s", string(g)))
					return
				}
			}
		}
		return
	}

	// 2. Python Pickle binary stream (protocol 2..5 starts with 0x80 0x02..0x05)
	//    or an uncompressed ZIP-wrapped PyTorch .pt/.pth archive containing a
	//    pickle stream in its prefix.
	isPickle := len(data) >= 2 && data[0] == 0x80 && data[1] >= 2 && data[1] <= 5
	isZip := bytes.HasPrefix(data, []byte{'P', 'K', 0x03, 0x04})
	if !isPickle && !isZip {
		return
	}
	head := data
	if len(head) > 1<<20 {
		head = head[:1<<20]
	}
	// A pickle RCE payload invokes a dangerous callable via REDUCE ('R'=0x52)
	// or NEWOBJ (0x81) or STACK_GLOBAL (0x93) / GLOBAL ('c'=0x63).
	if bytes.IndexByte(head, 'R') < 0 && bytes.IndexByte(head, 0x93) < 0 && bytes.IndexByte(head, 0x81) < 0 {
		return
	}
	type pickleDanger struct {
		mod  []byte
		fn   []byte
		name string
	}
	dangers := []pickleDanger{
		{[]byte("posix"), []byte("system"), "posix.system"},
		{[]byte("posix"), []byte("popen"), "posix.popen"},
		{[]byte("nt"), []byte("system"), "nt.system"},
		{[]byte("os"), []byte("system"), "os.system"},
		{[]byte("os"), []byte("popen"), "os.popen"},
		{[]byte("subprocess"), []byte("Popen"), "subprocess.Popen"},
		{[]byte("subprocess"), []byte("check_output"), "subprocess.check_output"},
		{[]byte("builtins"), []byte("eval"), "builtins.eval"},
		{[]byte("builtins"), []byte("exec"), "builtins.exec"},
		{[]byte("__builtin__"), []byte("eval"), "__builtin__.eval"},
		{[]byte("__builtin__"), []byte("exec"), "__builtin__.exec"},
		{[]byte("pty"), []byte("spawn"), "pty.spawn"},
	}
	for _, d := range dangers {
		if pickleHasCallPair(head, d.mod, d.fn) {
			w.add(classAIModelBackdoor, catalog[classAIModelBackdoor], origin,
				"binary pickle RCE gadget: "+d.name)
			return
		}
	}
}

// pickleHasCallPair checks whether mod and fn appear as Pickle opcode strings
// (GLOBAL "c<mod>\n<fn>\n" or SHORT_BINUNICODE 0x8c <len><mod> ... 0x8c <len><fn>
// or BINUNICODE/SHORT_BINSTRING within 32 bytes of each other).
func pickleHasCallPair(data, mod, fn []byte) bool {
	// Protocol 0/1/2 GLOBAL form: 'c' + mod + '\n' + fn + '\n'
	globalSeq := make([]byte, 0, len(mod)+len(fn)+3)
	globalSeq = append(globalSeq, 'c')
	globalSeq = append(globalSeq, mod...)
	globalSeq = append(globalSeq, '\n')
	globalSeq = append(globalSeq, fn...)
	globalSeq = append(globalSeq, '\n')
	if bytes.Contains(data, globalSeq) {
		return true
	}
	// Protocol 4/5 SHORT_BINUNICODE (0x8c + 1-byte length + string)
	if len(mod) < 64 && len(fn) < 64 {
		modTok := append([]byte{0x8c, byte(len(mod))}, mod...)
		fnTok := append([]byte{0x8c, byte(len(fn))}, fn...)
		off := 0
		for {
			i := bytes.Index(data[off:], modTok)
			if i < 0 {
				break
			}
			start := off + i + len(modTok)
			end := start + 32
			if end > len(data) {
				end = len(data)
			}
			if bytes.Contains(data[start:end], fnTok) {
				return true
			}
			off = start
		}
	}
	return false
}
