//go:build !android

package patches

import "context"

func collectAndroid(context.Context, *Assessment) {}
