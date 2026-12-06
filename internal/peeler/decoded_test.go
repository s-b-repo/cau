package peeler

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/s-b-repo/cau/internal/safefs"
)

func findBz2(t *testing.T) []byte {
	t.Helper()
	var got []byte
	_ = filepath.WalkDir("/usr/share/doc", func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && filepath.Ext(p) == ".bz2" && len(got) == 0 {
			got, _ = os.ReadFile(p)
			return filepath.SkipAll
		}
		return nil
	})
	if len(got) == 0 {
		t.Skip("no .bz2 sample on this host")
	}
	return got
}

// The memo removes the decode, and the peeler's own answer does not move: the
// same layers are unwrapped either way. This pins the share, which the engine
// makes use of and which concurrency between detectors only limits.
func TestSharedDecodeRemovesTheSecondReader(t *testing.T) {
	bz := findBz2(t)

	alloc := func(f func()) uint64 {
		var a, b runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&a)
		f()
		runtime.ReadMemStats(&b)
		return b.TotalAlloc - a.TotalAlloc
	}

	// 1. The peeler on its own, which is what a scan that does not share pays.
	cold := alloc(func() { New().Peel(context.Background(), bz) })

	// 2. A memo filled by a bounded prefix read, then the peeler.
	memo := &safefs.DecodedPrefix{}
	prefix := safefs.ReadBzip2Prefix(bz)
	memo.Remember(bz, prefix, safefs.Bzip2MaxPrefix)

	warm := alloc(func() {
		p := New(WithDecoded(memo))
		p.Peel(context.Background(), bz)
	})

	// 3. Check the layer is actually wired.
	layer, ok := New(WithDecoded(memo)).unwrappers[2].(bzip2Layer)
	if !ok || layer.shared == nil {
		t.Fatal("WithDecoded did not wire the bzip2 layer")
	}

	if warm >= cold {
		t.Errorf("the memo did not remove the decode: warm %d >= cold %d", warm, cold)
	}
}

// Sharing the decode must not change what the peel finds: the same layers come
// off whether the bytes came from the memo or from this walk's own reader.
func TestSharedDecodeChangesNothingThePeelFinds(t *testing.T) {
	bz := findBz2(t)
	memo := &safefs.DecodedPrefix{}
	memo.Remember(bz, safefs.ReadBzip2Prefix(bz), safefs.Bzip2MaxPrefix)

	alone := New().Peel(context.Background(), bz)
	shared := New(WithDecoded(memo)).Peel(context.Background(), bz)

	if alone.Outcome != shared.Outcome || alone.Score != shared.Score {
		t.Fatalf("the memo changed the outcome: %q/%d vs %q/%d",
			alone.Outcome, alone.Score, shared.Outcome, shared.Score)
	}
	if alone.MaxDepth != shared.MaxDepth {
		t.Fatalf("the memo changed the depth: %d vs %d", alone.MaxDepth, shared.MaxDepth)
	}
	if alone.PrimarySignature != shared.PrimarySignature {
		t.Fatalf("the memo changed the signature: %q vs %q",
			alone.PrimarySignature, shared.PrimarySignature)
	}
	if len(alone.Chains) != len(shared.Chains) {
		t.Fatalf("the memo changed the chains: %+v vs %+v", alone.Chains, shared.Chains)
	}
	for i := range alone.Chains {
		a, b := alone.Chains[i], shared.Chains[i]
		if len(a.Transforms) != len(b.Transforms) || a.Depth != b.Depth || a.Terminal != b.Terminal {
			t.Fatalf("chain %d differs: %+v vs %+v", i, a, b)
		}
		for j := range a.Transforms {
			if a.Transforms[j] != b.Transforms[j] {
				t.Fatalf("chain %d transform %d differs: %q vs %q", i, j, a.Transforms[j], b.Transforms[j])
			}
		}
	}
}
