//go:build linux && !android

package hwanchor

func captureNative(Options) (*Snapshot, bool, error) {
	return nil, false, nil
}
