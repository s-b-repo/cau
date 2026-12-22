package peeler

import (
	"bytes"
	"encoding/base32"
	"errors"
	"strings"
	"testing"
)

func TestBase32UnwrapRejectsOverLimitBeforeAlloc(t *testing.T) {
	encoded := []byte(base32.StdEncoding.EncodeToString(bytes.Repeat([]byte("hello world! "), 10)))
	if _, err := (base32Layer{}).Unwrap(encoded, 16); !errors.Is(err, errBombCap) {
		t.Fatalf("base32Layer.Unwrap over limit: got %v, want errBombCap", err)
	}
}

func TestUTF16UnwrapRejectsOverLimitBeforeAlloc(t *testing.T) {
	plain := strings.Repeat("A", 64)
	u16 := make([]byte, 0, len(plain)*2)
	for i := 0; i < len(plain); i++ {
		u16 = append(u16, plain[i], 0)
	}
	if _, err := (utf16Layer{}).Unwrap(u16, 16); !errors.Is(err, errBombCap) {
		t.Fatalf("utf16Layer.Unwrap over limit: got %v, want errBombCap", err)
	}
}
