//go:build linux

package targets

func discoverPlatformExternalStorage(opts Options) []ExternalMount {
	return discoverLinuxExternalMounts(opts)
}
