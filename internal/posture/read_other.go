//go:build !windows && !darwin && (!linux || android)

package posture

import (
	"context"
	"runtime"
)

func read(context.Context) Report {
	return newReport(runtime.GOOS, "none", "none", unsupported)
}
