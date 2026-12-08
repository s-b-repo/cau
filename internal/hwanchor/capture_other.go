//go:build !linux && !windows && !darwin

package hwanchor

func captureNative(Options) (*Snapshot, bool, error) {
	return nil, false, nil
}
