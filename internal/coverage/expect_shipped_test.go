package coverage

import (
	"os"
	"testing"

	"github.com/s-b-repo/cau/internal/attack"
)

// The committed expectation is a shipped artifact, so its shape is pinned
// here: it parses, it exercises every declared state, its partial rows are
// the acknowledged-incomplete set, and every not-covered row is catalogued
// (a row the ATT&CK catalog cannot name would render blank in the matrix).
// The comparison against the live matrix is the CLI gate's job
// (TestCLICoverageGateAndRecord and `make coverage-gate`), not this test's.
func TestShippedExpectation(t *testing.T) {
	f, err := os.Open("../../baselines/attack-coverage.txt")
	if err != nil {
		t.Fatalf("shipped expectation: %v", err)
	}
	defer f.Close()
	e, err := ParseExpect(f)
	if err != nil {
		t.Fatalf("shipped expectation does not parse: %v", err)
	}
	counts := map[string]int{}
	var partial []string
	for _, r := range e.Rows {
		counts[r.State]++
		if r.Note == "" {
			t.Errorf("%s (%s) carries no note; every row states what covers it or who owns it", r.ID, r.State)
		}
		switch r.State {
		case StatePartial:
			partial = append(partial, r.ID)
		case StateGap, StateNone:
			if n := attack.Name(r.ID); n == "" {
				t.Errorf("%s is declared %s but the ATT&CK catalog cannot name it; add the catalog entry", r.ID, r.State)
			}
		}
	}
	for _, state := range []string{StateCovered, StatePartial, StateNone} {
		if counts[state] == 0 {
			t.Errorf("the shipped expectation declares no %q row; the counterfactual must stay visible", state)
		}
	}
	// The acknowledged-incomplete set is fixed: three rows, each naming where
	// its incompleteness lives. A row removed from this list means its facet
	// shipped (recorded as covered on purpose) or was silently dropped.
	want := map[string]bool{"T1057": true, "T1082": true, "T1564.001": true}
	if len(partial) != len(want) {
		t.Errorf("partial rows = %v, want %v", partial, want)
	}
	for _, id := range partial {
		if !want[id] {
			t.Errorf("unexpected partial row %s", id)
		}
	}
}
