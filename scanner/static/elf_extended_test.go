package static

import (
	"encoding/binary"
	"testing"
)

// S1-11 regression tests for ELF extended numbering (gABI):
//   - PN_XNUM (e_phnum == 0xffff): the real program-header count is section
//     0's sh_info.
//   - SHN_XINDEX (e_shstrndx == 0xffff): the real section-name string-table
//     index is section 0's sh_link.
//
// The fixtures are the builder's ordinary ELFs with those two header fields
// replaced by the escape values and section 0 patched to carry the real
// numbers, exactly as a linker emits for an image too large for the 16-bit
// fields.

func mutateExtendedNumbering(t *testing.T, data []byte, is64 bool, phnum uint32, shstrndx uint32) []byte {
	t.Helper()
	order := binary.LittleEndian
	out := append([]byte(nil), data...)
	var shoff uint64
	if is64 {
		shoff = order.Uint64(out[40:])
		order.PutUint16(out[56:], 0xffff) // e_phnum = PN_XNUM
		order.PutUint16(out[62:], 0xffff) // e_shstrndx = SHN_XINDEX
	} else {
		shoff = uint64(order.Uint32(out[32:]))
		order.PutUint16(out[44:], 0xffff)
		order.PutUint16(out[50:], 0xffff)
	}
	if shoff == 0 || shoff+64 > uint64(len(out)) {
		t.Fatalf("fixture section table at %d out of range", shoff)
	}
	sec0 := out[int(shoff):]
	if is64 {
		order.PutUint32(sec0[44:], phnum)    // sh_info
		order.PutUint32(sec0[40:], shstrndx) // sh_link
	} else {
		order.PutUint32(sec0[28:], phnum)
		order.PutUint32(sec0[24:], shstrndx)
	}
	return out
}

func TestELFExtendedNumbering64(t *testing.T) {
	base := buildELF(t, benignELFSpec())
	ref, err := ParseELF(base)
	if err != nil {
		t.Fatal(err)
	}
	strtab := -1
	for i, s := range ref.Sections {
		if s.Name == ".shstrtab" {
			strtab = i
		}
	}
	if strtab < 0 {
		t.Fatalf("fixture has no .shstrtab section: %+v", ref.Sections)
	}

	data := mutateExtendedNumbering(t, base, true, uint32(len(ref.Segments)), uint32(strtab))
	e, err := ParseELF(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Segments) != len(ref.Segments) {
		t.Errorf("PN_XNUM: parsed %d segments, want %d from sh_info", len(e.Segments), len(ref.Segments))
	}
	var textName string
	for _, s := range e.Sections {
		if s.Name == ".text" {
			textName = s.Name
		}
	}
	if textName != ".text" {
		t.Errorf("SHN_XINDEX: section names not resolved through sh_link index %d: %+v", strtab, e.Sections)
	}
}

func TestELFExtendedNumbering32(t *testing.T) {
	spec := benignELFSpec()
	spec.class32 = true
	base := buildELF(t, spec)
	ref, err := ParseELF(base)
	if err != nil {
		t.Fatal(err)
	}
	strtab := -1
	for i, s := range ref.Sections {
		if s.Name == ".shstrtab" {
			strtab = i
		}
	}
	if strtab < 0 {
		t.Fatalf("32-bit fixture has no .shstrtab: %+v", ref.Sections)
	}
	data := mutateExtendedNumbering(t, base, false, uint32(len(ref.Segments)), uint32(strtab))
	e, err := ParseELF(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Segments) != len(ref.Segments) {
		t.Errorf("PN_XNUM(32): parsed %d segments, want %d", len(e.Segments), len(ref.Segments))
	}
	found := false
	for _, s := range e.Sections {
		if s.Name == ".text" {
			found = true
		}
	}
	if !found {
		t.Errorf("SHN_XINDEX(32): .text name not resolved: %+v", e.Sections)
	}
}

// A section-0 sh_info claiming an absurd PN_XNUM count must be capped by
// the segment bound, not trusted into a huge walk.
func TestELFPNXNUMAbsurdCountIsCapped(t *testing.T) {
	base := buildELF(t, benignELFSpec())
	data := mutateExtendedNumbering(t, base, true, 0xffffffff, 0)
	e, err := ParseELF(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Segments) > maxELFSegments {
		t.Errorf("absurd PN_XNUM produced %d segments, over the %d cap", len(e.Segments), maxELFSegments)
	}
}
