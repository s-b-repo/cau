//go:build android

package netscan

import (
	"context"
	"strings"

	"github.com/s-b-repo/cau/internal/nativecmd"
)

const (
	androidGetprop = "/system/bin/getprop"
	androidCmd     = "/system/bin/cmd"
)

func readHostDNS(ctx context.Context) DNSPosture {
	output, warned, err := nativecmd.Unix(ctx, androidGetprop)
	addrs := androidDNSAddresses(string(output))
	if len(addrs) == 0 && err == nil {
		// Fall back to direct property lookups if full getprop listing was restricted.
		for _, prop := range []string{"net.dns1", "net.dns2", "net.dns3", "net.dns4"} {
			v, w, e := nativecmd.Unix(ctx, androidGetprop, prop)
			if e == nil && !w {
				if s := strings.TrimSpace(string(v)); s != "" {
					addrs = append(addrs, s)
				}
			}
		}
	}
	src := readNativeDNS("android-properties", addrs, warned, err)
	// Annotate Private DNS mode if configured via global settings.
	if modeOut, w, e := nativecmd.Unix(ctx, androidCmd, "settings", "get", "global", "private_dns_mode"); e == nil && !w {
		mode := strings.TrimSpace(string(modeOut))
		if mode == "hostname" {
			if hostOut, hw, he := nativecmd.Unix(ctx, androidCmd, "settings", "get", "global", "private_dns_specifier"); he == nil && !hw {
				if host := strings.TrimSpace(string(hostOut)); host != "" && host != "null" {
					src.Path = "android-properties (private-dns: " + host + ")"
				}
			}
		}
	}
	return nativeDNSPosture(src)
}
