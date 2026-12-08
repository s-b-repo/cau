package peeler

import (
	"fmt"
)

// xorLayer is single-byte XOR: the encoding a dropper reaches for when it wants
// neither base64's alphabet nor a key schedule. Every key is one candidate
// branch (multiUnwrapper), because the layer is the key and the key is the
// whole secret — there is nothing to rank, so the plausibility gate does the
// selecting.
//
// The gate is stricter than base decoding's: a wrong key on zero-padded binary
// turns 0x00 runs into spaces or punctuation, which would pass a bare printable
// check and explode the frontier. We skip known binary formats up front, test
// candidate keys against a per-window byte histogram with zero allocations, and
// accept only keys that yield a known format or realistic, diverse text.
type xorLayer struct{}

func (xorLayer) Name() string { return "xor" }

// Detect skips tiny blobs, known binary/script formats, and plain readable
// scripts. Printable blobs are still checked for magic-bearing XOR payloads
// (for example, a shell script XORed with 0x5a happens to stay printable),
// while arbitrary text-histogram XOR keys only run on non-printable windows.
func (xorLayer) Detect(b []byte) bool {
	if len(b) < minLayerLen {
		return false
	}
	w := window(b)
	if knownFormat(w) || (zipLayer{}).Detect(b) || scriptLike(w) {
		return false
	}
	return true
}

// maxXorCandidates bounds how many keys one blob may open branches for. Kept
// well below DefaultLimits().MaxChildren so XOR guesses never exhaust frontier
// width on their own.
const maxXorCandidates = 3

func (xorLayer) Unwrap(b []byte, limit int64) ([]byte, error) {
	return firstOf(xorLayer{}.UnwrapAll(b, limit))
}

type byteBucket struct {
	val   byte
	count int
}

type xorWindowInfo struct {
	data         []byte
	buckets      []byteBucket
	textEligible bool
}

func inspectXorWindow(w []byte) xorWindowInfo {
	var counts [256]int
	printable := 0
	for _, c := range w {
		counts[c]++
		if isPrintableASCII(c) {
			printable++
		}
	}
	// A window that is already printable text is not XOR-encoded; XORing it
	// with small keys (0x01, 0x20, ...) would only produce shifted ASCII noise.
	alreadyPrintable := float64(printable)/float64(len(w)) >= minPlainFraction
	var buckets []byteBucket
	maxFreq := 0
	for v, n := range counts {
		if n == 0 {
			continue
		}
		buckets = append(buckets, byteBucket{val: byte(v), count: n})
		if n > maxFreq {
			maxFreq = n
		}
	}
	// Single-byte XOR is a bijection, so distinct byte count and modal byte
	// frequency are invariant under every key. A zero-padded or repetitive
	// window can never XOR into realistic text.
	minDistinct := min(12, max(4, len(w)/2))
	textEligible := !alreadyPrintable && len(buckets) >= minDistinct && maxFreq*2 <= len(w)
	return xorWindowInfo{
		data:         w,
		buckets:      buckets,
		textEligible: textEligible,
	}
}

func isPrintableASCII(c byte) bool {
	return (c >= 0x20 && c < 0x7f) || c == '\n' || c == '\r' || c == '\t'
}

func isAlnumASCII(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

// magicFirstByte reports whether c can begin a format recognised by knownFormat
// or zipLayer, avoiding full trial XORs on keys that cannot match any header.
func magicFirstByte(c byte) bool {
	switch c {
	case 0x7f, 'M', 0x1f, 'B', '#', 'P':
		return true
	}
	return (c&0x0f) == 8 && (c>>4) <= 7 // zlib CMF
}

func (xorLayer) UnwrapAll(b []byte, limit int64) ([]Decoded, error) {
	if len(b) < minLayerLen {
		return nil, ErrNotThisLayer
	}
	w0 := window(b)
	if knownFormat(w0) || (zipLayer{}).Detect(b) || scriptLike(w0) {
		return nil, ErrNotThisLayer
	}
	// The key is chosen on windows before the whole blob is XOR-ed: 255 keys
	// over a large blob, to discover that 254 of them are noise, is the cost
	// this avoids. The payload is rarely at offset zero — a dropper smuggles
	// it inside filler — so several windows are tried, not just the head.
	var peeks []xorWindowInfo
	if printableFraction(w0) < minPlainFraction {
		rawPeeks := xorWindows(b)
		peeks = make([]xorWindowInfo, len(rawPeeks))
		for i, w := range rawPeeks {
			peeks[i] = inspectXorWindow(w)
		}
	}
	var trialBuf [peekWindow]byte
	out := make([]Decoded, 0, maxXorCandidates)
	for key := 1; key < 256; key++ {
		if len(out) >= maxXorCandidates {
			break
		}
		k := byte(key)
		plausibleKey := false

		// Check magic-bearing binary/script formats at offset 0 only when the
		// decoded first byte can start a known header.
		if magicFirstByte(w0[0] ^ k) {
			trial := trialBuf[:len(w0)]
			xorInto(trial, w0, k)
			if knownFormat(trial) || (zipLayer{}).Detect(trial) {
				plausibleKey = true
			}
		}

		// Check realistic decoded text via per-window histograms (zero allocs).
		if !plausibleKey {
			for i := range peeks {
				info := &peeks[i]
				if !info.textEligible {
					continue
				}
				printable, alnum := 0, 0
				for _, bk := range info.buckets {
					c := bk.val ^ k
					if isPrintableASCII(c) {
						printable += bk.count
						if isAlnumASCII(c) {
							alnum += bk.count
						}
					}
				}
				n := len(info.data)
				if float64(printable)/float64(n) >= minPlainFraction && alnum*2 >= n {
					plausibleKey = true
					break
				}
			}
		}

		if !plausibleKey {
			continue
		}
		if int64(len(b)) > limit {
			return nil, errBombCap
		}
		limit -= int64(len(b))
		data := make([]byte, len(b))
		xorInto(data, b, k)
		out = append(out, Decoded{
			Data:  data,
			Label: fmt.Sprintf("xor-0x%02x", key),
		})
	}
	if len(out) == 0 {
		return nil, ErrNotThisLayer
	}
	return out, nil
}

// xorWindows returns the slices a key is trialled against: the head window and
// a few evenly spaced samples across the blob, each window-sized. A payload
// behind binary filler is invisible at offset zero and obvious once a window
// lands on it.
func xorWindows(b []byte) [][]byte {
	const samples = 5
	if len(b) <= peekWindow {
		return [][]byte{b}
	}
	wins := make([][]byte, 0, samples)
	stride := (len(b) - peekWindow) / (samples - 1)
	for off := 0; off+samples-1 <= len(b)-peekWindow+stride && len(wins) < samples; off += max(stride, 1) {
		end := min(off+peekWindow, len(b))
		wins = append(wins, b[off:end])
		if len(wins) == 1 && stride <= 0 {
			break
		}
	}
	if len(wins) == 0 {
		wins = append(wins, window(b))
	}
	return wins
}

// xorInto writes src[i]^key into dst; dst and src are the same length.
func xorInto(dst, src []byte, key byte) {
	for i, c := range src {
		dst[i] = c ^ key
	}
}
