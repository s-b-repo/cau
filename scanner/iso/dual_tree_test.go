package iso

import "testing"

// S1-06: an image whose Joliet tree is benign but whose primary tree carries
// the hostile payload must be detected from the primary tree. The builder in
// iso_test.go gives both descriptors the same root, so this file lays out
// distinct roots by hand (reusing its record/extent builders).

func buildDualRootISO() []byte {
	// Sectors: 16 PVD (root 20), 17 SVD Joliet (root 21), 18 terminator,
	// 19 pad, 20 PVD root extent, 21 Joliet root extent.
	const (
		pvdLBA  = 16
		svdLBA  = 17
		vdstLBA = 18
		pvdRoot = 20
		jolRoot = 21
		sectors = 22
	)
	data := make([]byte, sectors*sectorSize)

	// Primary tree: the lure a Joliet-only walk never sees.
	pvdRecs := [][]byte{
		buildDirRecord(fileID("invoice.lnk", false), false, false, pvdRoot, 1500),
		buildDirRecord(fileID("payload.exe", false), false, true, pvdRoot+2, 40000),
		buildDirRecord(fileID("readme.txt", false), false, false, 42, 100), // same extent as Joliet readme
	}
	copy(data[pvdRoot*sectorSize:], buildDirExtent(pvdRoot, pvdRoot, pvdRecs))

	// Joliet tree: benign only.
	jolRecs := [][]byte{
		buildDirRecord(fileID("readme.txt", true), false, false, 42, 100), // same extent as PVD README.TXT
		buildDirRecord(fileID("notes.pdf", true), false, false, jolRoot+1, 2048),
	}
	copy(data[jolRoot*sectorSize:], buildDirExtent(jolRoot, jolRoot, jolRecs))

	mkDesc := func(typ byte, rootLBA uint32, joliet bool) []byte {
		vd := make([]byte, sectorSize)
		vd[0] = typ
		copy(vd[1:6], stdIdentifier)
		vd[6] = 1
		if joliet {
			copy(vd[escapeSeqOffset:], []byte{0x25, 0x2F, 0x45})
		}
		putBoth16(vd[128:], sectorSize)
		copy(vd[rootRecOffset:], buildDirRecord([]byte{0x00}, true, false, rootLBA, sectorSize))
		return vd
	}
	copy(data[pvdLBA*sectorSize:], mkDesc(vdTypePrimary, pvdRoot, false))
	copy(data[svdLBA*sectorSize:], mkDesc(vdTypeSupplementary, jolRoot, true))
	term := make([]byte, sectorSize)
	term[0] = vdTypeTerminator
	copy(term[1:6], stdIdentifier)
	copy(data[vdstLBA*sectorSize:], term)
	return data
}

func TestDualTreePVDOnlyPayloadDetected(t *testing.T) {
	r := Analyze(buildDualRootISO(), Options{})
	if !r.Detected() {
		t.Fatalf("PVD-only payload in a dual-tree image was not detected: score %d findings %+v parsed %+v",
			r.Score, r.Findings, r.Parsed)
	}
	for _, class := range []string{"iso.payload.executable", "iso.lure.lnk-and-payload"} {
		if _, ok := findClass(r.Findings, class); !ok {
			t.Fatalf("missing %s; got %+v", class, r.Findings)
		}
	}
	if r.Parsed == nil || !r.Parsed.HasJoliet {
		t.Fatalf("Joliet presence not reported: %+v", r.Parsed)
	}
	// Joliet readme.txt and PVD README.TXT share an extent and fold to the
	// same path, so the merged inventory counts it once: invoice.lnk,
	// payload.exe, readme.txt, notes.pdf = 4 files (not 5 from two walks).
	if r.Parsed.Files != 4 {
		t.Fatalf("merged files = %d, want 4 (dual-tree dedup): %+v", r.Parsed.Files, r.Parsed)
	}
}
