package netblock

import (
	"testing"
	"time"
)

func TestParseNFTSetFractionalExpires(t *testing.T) {
	raw := []byte(`{"nftables":[{"set":{"name":"blocked4","elem":[{"elem":{"val":"203.0.113.5","expires":1.5}}]}}]}`)
	entries, err := parseNFTSet(raw, "blocked4")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Addr != "203.0.113.5" {
		t.Fatalf("unexpected entries: %+v", entries)
	}
	rem := time.Until(entries[0].Expires)
	if rem < 1200*time.Millisecond || rem > 1600*time.Millisecond {
		t.Fatalf("fractional expires truncated/wrong: remaining=%s (want ~1.5s)", rem)
	}
}
