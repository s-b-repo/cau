//go:build !linux

package posture

func isBPFFSMount(string) bool { return false }
