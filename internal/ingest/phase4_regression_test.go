package ingest

import "testing"

func TestFromFalcoClampsOverflowPID(t *testing.T) {
	sigs, err := fromFalco([]byte(`{"rule":"test","priority":"warning","output_fields":{"proc.pid":1e30}}`), "host1")
	if err != nil {
		t.Fatal(err)
	}
	if len(sigs) != 1 {
		t.Fatalf("got %d signals, want 1", len(sigs))
	}
	if sigs[0].PID != 0 {
		t.Fatalf("overflow float64 proc.pid became %d, want 0", sigs[0].PID)
	}
}
