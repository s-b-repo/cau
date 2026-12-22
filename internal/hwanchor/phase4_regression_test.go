package hwanchor

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestExtendedPCRsValidationAndClone(t *testing.T) {
	pcrHex := strings.Repeat("a", 64)
	snap := &Snapshot{
		Schema: SchemaVersion,
		DMI:    map[string]Field{},
		TPM: TPM{
			State:        StateOK,
			VersionMajor: Field{State: StateOK, Value: "2"},
			ExtendedPCRs: []PCR{{Index: 8, Field: Field{State: StateOK, Value: pcrHex}}},
		},
		RNG: RNG{State: StateAbsent},
	}
	red := Redact(snap)
	red.TPM.ExtendedPCRs[0].Value = strings.Repeat("b", 64)
	if snap.TPM.ExtendedPCRs[0].Value != pcrHex {
		t.Fatal("Redact/clone aliased ExtendedPCRs slice")
	}

	// Valid extended PCR parses cleanly.
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(raw); err != nil {
		t.Fatalf("valid extended PCR rejected: %v", err)
	}

	// Disallowed extended PCR index must be rejected.
	snap.TPM.ExtendedPCRs[0].Index = 99
	bad, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(bad); err == nil {
		t.Fatal("invalid extended PCR index 99 was accepted")
	}
}
