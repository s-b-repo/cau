package coverage

import "testing"

func TestSourceProfileIncludesTradecraft(t *testing.T) {
	pyramid, tier := sourceProfile(SourceTradecraft)
	if pyramid != PyramidTTPs || tier != TierSuspicious {
		t.Fatalf("sourceProfile(tradecraft) = (%q, %q), want (%q, %q)", pyramid, tier, PyramidTTPs, TierSuspicious)
	}
	if _, ok := atoi("99999999999999999999999999"); ok {
		t.Fatal("atoi accepted overflowing digit string")
	}
}
