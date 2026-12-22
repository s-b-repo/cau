package firmware

import (
	"fmt"
	"testing"
)

func TestExtractCPIODoesNotUnderflowDataStart(t *testing.T) {
	// 110-byte newc header + 1-byte name => nameEnd=111, aligned dataStart=112 > len(data)=111.
	hdr := fmt.Sprintf("070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x",
		1, 0o100644, 0, 0, 1, 0, 4, 0, 0, 0, 0, 1, 0)
	data := append([]byte(hdr), 'a')
	total := int64(0)
	if _, _, err := extractCPIO(data, 0, DefaultLimits(), &total); err == nil {
		t.Fatal("expected error on truncated unaligned cpio member")
	}
}
