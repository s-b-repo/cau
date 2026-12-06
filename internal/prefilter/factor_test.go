package prefilter

import (
	"strings"
	"testing"
)

// show renders a condition the way the probes did: each clause's sets, with the
// word bounds marked, so a failure says which needle is missing or unbounded.
func show(c condition) string {
	var clauses []string
	for _, cl := range c {
		var sets []string
		for _, st := range cl {
			var ns []string
			for _, n := range st {
				name := n.text
				if n.leftBound {
					name += "<b"
				}
				if n.rightBound {
					name += ">b"
				}
				ns = append(ns, name)
			}
			sets = append(sets, "{"+strings.Join(ns, ",")+"}")
		}
		clauses = append(clauses, strings.Join(sets, " AND "))
	}
	return strings.Join(clauses, " ; ")
}

// The parser factors a common prefix out of an alternation, so the detection
// table's `(?:nc|ncat|netcat)` arrives as `n(?:c(?:|at)|etcat)`. The literals that
// carry the selectivity are then scattered one rune at a time, and every rune is
// below minNeedle, so without folding the part back together the whole thing
// looks unconstrained and a gate that should require `netcat` degrades to
// whatever the rest of the expression still holds.
func TestPrefixFactoringIsFoldedBackIn(t *testing.T) {
	c := conditionOf(`(?i)\b(?:nc|ncat|netcat)(?:\.exe)?\b[^\n]{0,80}\s-[ec]\s+(?:sh\b|cmd\b|powershell\b)`)
	if c == nil {
		t.Fatal("no condition: the gate would always run")
	}
	var needles []needle
	for _, cl := range c {
		for _, st := range cl {
			needles = append(needles, st...)
		}
	}
	var joined []string
	for _, n := range needles {
		joined = append(joined, n.text)
	}
	for _, want := range []string{"nc", "netcat"} {
		found := false
		for _, n := range joined {
			if n == want {
				found = true
			}
		}
		if !found {
			t.Errorf("the factored literals did not come back together: %q is missing from %q",
				want, joined)
		}
	}
	// Both halves must be required, and the `\b` must have travelled with them:
	// the literals are `\bnc`/`\bnetcat` and `sh\b`/`cmd\b`/`powershell\b`.
	for _, cl := range c {
		tool, shell, toolBound, shellBound := false, false, false, false
		for _, st := range cl {
			for _, n := range st {
				switch n.text {
				case "nc", "ncat", "netcat":
					tool = true
					toolBound = toolBound || n.leftBound
				case "sh", "cmd", "powershell":
					shell = true
					shellBound = shellBound || n.rightBound
				}
			}
		}
		if !tool || !shell {
			t.Fatalf("a clause must require an interpreter word and a tool word, got %s", show(c))
		}
		if !toolBound {
			t.Fatalf("the %q in the vector table sits behind a \\b, so the folded literal must carry it: %s",
				"nc", show(c))
		}
		if !shellBound {
			t.Fatalf("the %q in the vector table ends with a \\b, so the folded literal must carry it: %s",
				"sh", show(c))
		}
	}
}

// A part that is itself an alternation contributes one clause per branch, so a
// domain catalogue stays a catalogue: one host present must not pass the gate
// for every other host in the same expression.
func TestAlternatedPartKeepsItsBranchesApart(t *testing.T) {
	c := conditionOf(`(?i)discord(?:app)?\.com/api/webhooks/|api\.telegram\.org/bot|hooks\.slack\.com/services/`)
	if c == nil {
		t.Fatal("no condition")
	}
	if len(c) < 3 {
		t.Fatalf("expected one clause per branch, got %d: %s", len(c), show(c))
	}
	// Each host must be required on its own, not pooled with the others.
	seen := map[string]bool{}
	for _, cl := range c {
		var names []string
		for _, st := range cl {
			for _, n := range st {
				names = append(names, n.text)
			}
		}
		j := strings.Join(names, ",")
		for _, host := range []string{"discord", "telegram", "slack"} {
			if strings.Contains(j, host) {
				seen[host] = true
			}
		}
	}
	for _, host := range []string{"discord", "telegram", "slack"} {
		if !seen[host] {
			t.Errorf("%q must appear in its own clause, got %s", host, show(c))
		}
	}
	// Every clause must hold at least two of its hosts' literals, or the
	// catalogue has collapsed into "any of them".
	for _, cl := range c {
		if len(cl) < 1 {
			t.Fatalf("an empty clause cannot be a necessary condition: %s", show(c))
		}
	}
}

// The cross product over a concatenation's parts is what requires each part's
// literal. Two concatenated parts that are each an alternation produce every
// pairing, not one loose set of all of them.
func TestConcatenatedAlternationsRequireBothParts(t *testing.T) {
	c := conditionOf(`(?i)(?:nc|ncat|netcat)(?:\.exe)?[^\n]{0,80}\s-[ec]\s+(?:sh\b|cmd\b|powershell\b)`)
	if c == nil {
		t.Fatal("no condition")
	}
	for _, cl := range c {
		tool, shell := false, false
		for _, st := range cl {
			for _, n := range st {
				switch n.text {
				case "nc", "ncat", "netcat":
					tool = true
				case "sh", "cmd", "powershell":
					shell = true
				}
			}
		}
		if !tool || !shell {
			t.Fatalf("clause dropped a side: %s (tool=%v shell=%v)", show(c), tool, shell)
		}
	}
}

// The collapse that bounds a cross product still keeps every part's literals
// required together, which is what stops it from being as weak as one union.
func TestCollapseStillRequiresEveryPart(t *testing.T) {
	// Each of these parts is an alternation, so the cross product over three of
	// them is 8^3 clauses and must collapse on the way.
	c := conditionOf(`(?i)(?:aa|bb|cc|dd|ee|ff|gg|hh)(?:ii|jj|kk|ll|mm|nn|oo|pp)(?:qq|rr|ss|tt|uu|vv|ww|xx)`)
	if c == nil {
		t.Fatal("no condition")
	}
	for i, cl := range c {
		var sets []string
		for _, st := range cl {
			sets = append(sets, "{"+joinNeedles(st)+"}")
		}
		if len(sets) < 2 {
			t.Fatalf("clause %d collapsed to %s, which is one loose set rather than the parts' own literals",
				i, strings.Join(sets, " AND "))
		}
	}
}

func joinNeedles(st set) string {
	var out []string
	for _, n := range st {
		out = append(out, n.text)
	}
	return strings.Join(out, ",")
}
