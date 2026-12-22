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
	legacy := legacyFilterLoaded()
	if nftBin, err := nativecmd.ResolveTrusted("nft"); err == nil {
		if ruleset, warned, rerr := nativecmd.Unix(ctx, nftBin, "-j", "list", "ruleset"); rerr == nil && !warned {
			readNftablesFirewall(&result.Firewall, ruleset, ownTable, legacy)
		}
	}
	// If nftables was unavailable or incomplete because legacy x_tables is in
	// use, inspect iptables (and ip6tables when ip6_tables filter is loaded),
	// then firewalld/ufw as fallback.
	if result.Firewall.Status != observed {
		if iptBin, err := nativecmd.ResolveTrusted("iptables"); err == nil {
			if out, warned, rerr := nativecmd.Unix(ctx, iptBin, "-S", "INPUT"); rerr == nil && !warned {
				readIPTablesFirewall(&result.Firewall, out)
			}
		}
		if legacy6FilterLoaded() {
			if ip6Bin, err := nativecmd.ResolveTrusted("ip6tables"); err == nil {
				if out6, warned6, rerr6 := nativecmd.Unix(ctx, ip6Bin, "-S", "INPUT"); rerr6 == nil && !warned6 {
					var fw6 Firewall
					readIPTablesFirewall(&fw6, out6)
					if fw6.Status == observed && len(fw6.Profiles) > 0 {
						fw6.Profiles[0].Name = "input6"
						if result.Firewall.Status != observed {
							result.Firewall.Source = "ip6tables-filter"
							result.Firewall.Status = observed
						}
						result.Firewall.Profiles = append(result.Firewall.Profiles, fw6.Profiles[0])
					}
				}
			}
		}
	}
	if result.Firewall.Status != observed {
		if fwBin, err := nativecmd.ResolveTrusted("firewall-cmd"); err == nil {
			if out, warned, rerr := nativecmd.Unix(ctx, fwBin, "--state"); rerr == nil && !warned && strings.TrimSpace(string(out)) == "running" {
				result.Firewall.Source = "firewalld"
				result.Firewall.Status = observed
				result.Firewall.Profiles = []FirewallProfile{{Name: "input", Enabled: true}}
			}
		}
	}
	if result.Firewall.Status != observed {
		if ufwBin, err := nativecmd.ResolveTrusted("ufw"); err == nil {
			if out, warned, rerr := nativecmd.Unix(ctx, ufwBin, "status"); rerr == nil && !warned {
				s := strings.ToLower(string(out))
				if strings.Contains(s, "status: active") {
					result.Firewall.Source = "ufw"
					result.Firewall.Status = observed
					result.Firewall.Profiles = []FirewallProfile{{Name: "input", Enabled: true}}
				} else if strings.Contains(s, "status: inactive") {
					result.Firewall.Source = "ufw"
					result.Firewall.Status = observed
					result.Firewall.Profiles = []FirewallProfile{{Name: "input", Enabled: false}}
				}
			}
		}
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
	result.MAC = readLinuxMAC("/sys")
	result.KernelHardening = readLinuxKernelHardening("/proc", "/sys")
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

func legacy6FilterLoaded() bool {
	names, err := readSmall("/proc/net/ip6_tables_names")
	return err == nil && strings.Contains(names, "filter")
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
