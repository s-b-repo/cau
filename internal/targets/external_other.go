//go:build !linux && !darwin && !windows

package targets

func discoverPlatformExternalStorage(_ Options) []ExternalMount {
	return nil
}
