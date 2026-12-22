//go:build windows

package safefs

// syncDir is a no-op on Windows because FlushFileBuffers fails on directory
// handles opened via os.Open. File contents are still flushed via tmp.Sync()
// before the rename.
func syncDir(string) error { return nil }
