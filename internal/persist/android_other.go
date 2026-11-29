//go:build !android

package persist

import "context"

func readAndroidSnapshot(context.Context) androidSnapshot {
	return androidSnapshot{incomplete: []string{"the Android audit runs only on Android"}}
}
