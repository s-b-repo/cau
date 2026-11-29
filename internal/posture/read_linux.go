//go:build linux && !android

package posture

import (
	"context"
	"os"
	"strings"
	"syscall"

	"github.com/s-b-repo/cau/internal/nativecmd"
)

// ownTable is the nftables table internal/netblock creates for CAU's own
// peer blocks (its default; a renamed table is still the host's firewall).
const ownTable = "cau"

func read(ctx context.Context) Report {
	result := newReport("linux", "nftables-ruleset", "dm-crypt-root", unavailable)
	// Listing the ruleset needs CAP_NET_ADMIN: without it the firewall stays
	// unavailable instead of being guessed from configuration files.
	if ruleset, warned, err := nativecmd.Unix(ctx, "/usr/sbin/nft", "-j", "list", "ruleset"); err == nil && !warned {
		readNftablesFirewall(&result.Firewall, ruleset, ownTable, legacyFilterLoaded())
	}
	if f, err := os.Open("/proc/self/mountinfo"); err == nil {
		majMin, source, ok := rootDevice(f)
		f.Close()
		if ok && strings.HasPrefix(majMin, "0:") && strings.HasPrefix(source, "/dev/") {
			// btrfs reports an anonymous device number; its source names the
			// block device that holds it.
			var st syscall.Stat_t
			if syscall.Stat(source, &st) == nil && st.Mode&syscall.S_IFMT == syscall.S_IFBLK {
				majMin = deviceNumber(uint64(st.Rdev))
			}
		}
		if ok {
			readDiskEncryption(&result.DiskEncryption, "/sys", majMin)
		}
	}
	return result
}

// legacyFilterLoaded reports whether the legacy x_tables filter table exists:
// its rules are invisible to nft, so an empty nft ruleset proves nothing.
func legacyFilterLoaded() bool {
	for _, p := range []string{"/proc/net/ip_tables_names", "/proc/net/ip6_tables_names"} {
		if names, err := readSmall(p); err == nil && strings.Contains(names, "filter") {
			return true
		}
	}
	return false
}

func deviceNumber(rdev uint64) string {
	major := (rdev>>8)&0xfff | (rdev>>32)&^0xfff
	minor := rdev&0xff | (rdev>>12)&^0xff
	return itoa(major) + ":" + itoa(minor)
}

func itoa(v uint64) string {
	if v == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}
