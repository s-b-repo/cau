package posture

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNftablesFirewall(t *testing.T) {
	cases := []struct {
		name, ruleset string
		legacy        bool
		status        string
		enabled       bool
	}{
		{"ufw policy drop", `{"nftables":[{"chain":{"family":"ip","table":"filter","name":"INPUT","hook":"input","policy":"drop"}}]}`, false, observed, true},
		{"firewalld final reject", `{"nftables":[
			{"chain":{"family":"inet","table":"firewalld","name":"filter_INPUT","hook":"input","policy":"accept"}},
			{"rule":{"family":"inet","table":"firewalld","chain":"filter_INPUT","expr":[{"match":{"op":"in","left":{"ct":{"key":"state"}},"right":["established","related"]}},{"accept":null}]}},
			{"rule":{"family":"inet","table":"firewalld","chain":"filter_INPUT","expr":[{"reject":{"type":"icmpx","expr":"admin-prohibited"}}]}}]}`, false, observed, true},
		{"debian default accept", `{"nftables":[{"chain":{"family":"inet","table":"filter","name":"input","hook":"input","policy":"accept"}}]}`, false, observed, false},
		{"only invalid drop", `{"nftables":[
			{"chain":{"family":"inet","table":"filter","name":"input","hook":"input","policy":"accept"}},
			{"rule":{"family":"inet","table":"filter","chain":"input","expr":[{"match":{"op":"in","left":{"ct":{"key":"state"}},"right":"invalid"}},{"drop":null}]}}]}`, false, observed, false},
		{"cau's own blocks are not a firewall", `{"nftables":[{"chain":{"family":"inet","table":"cau","name":"in","hook":"input","policy":"drop"}}]}`, false, observed, false},
		{"empty ruleset", `{"nftables":[{"metainfo":{"version":"1.1.1"}}]}`, false, observed, false},
		{"empty with legacy iptables", `{"nftables":[{"metainfo":{"version":"1.1.1"}}]}`, true, partial, false},
		{"forward drop only", `{"nftables":[{"chain":{"family":"ip","table":"filter","name":"FORWARD","hook":"forward","policy":"drop"}}]}`, false, observed, false},
		{"counted final drop", `{"nftables":[
			{"chain":{"family":"inet","table":"t","name":"in","hook":"input","policy":"accept"}},
			{"rule":{"family":"inet","table":"t","chain":"in","expr":[{"counter":{"packets":0,"bytes":0}},{"drop":null}]}}]}`, false, observed, true},
		{"garbage", `not json`, false, unavailable, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fw := Firewall{Status: unavailable, Profiles: []FirewallProfile{}}
			readNftablesFirewall(&fw, []byte(c.ruleset), "cau", c.legacy)
			if fw.Status != c.status {
				t.Fatalf("status = %s, want %s", fw.Status, c.status)
			}
			if c.status == observed && (len(fw.Profiles) != 1 || fw.Profiles[0].Enabled != c.enabled) {
				t.Fatalf("profiles = %+v, want input enabled=%t", fw.Profiles, c.enabled)
			}
			if c.status != observed && len(fw.Profiles) != 0 {
				t.Fatalf("an unobserved firewall reported profiles %+v", fw.Profiles)
			}
		})
	}
}

func TestRootDevice(t *testing.T) {
	mi := "22 1 0:21 / /proc rw - proc proc rw\n" +
		"29 1 254:1 / / rw,relatime shared:1 - ext4 /dev/mapper/kali--vg-root rw\n" +
		"40 29 259:2 / /boot rw - ext4 /dev/nvme0n1p2 rw\n"
	majMin, source, ok := rootDevice(strings.NewReader(mi))
	if !ok || majMin != "254:1" || source != "/dev/mapper/kali--vg-root" {
		t.Fatalf("got %q %q %t", majMin, source, ok)
	}
	if _, _, ok := rootDevice(strings.NewReader("22 1 0:21 / /proc rw - proc proc rw\n")); ok {
		t.Fatal("found a root mount that is not there")
	}
}

// sysfs builds a fake /sys: devs maps a device name to its dm uuid ("" for
// none) and its slaves.
func sysfs(t *testing.T, devs map[string]struct {
	uuid   string
	slaves []string
	num    string
}) string {
	t.Helper()
	root := t.TempDir()
	for name, d := range devs {
		dir := filepath.Join(root, "devices/virtual/block", name)
		must(t, os.MkdirAll(filepath.Join(dir, "slaves"), 0o755))
		if d.uuid != "" {
			must(t, os.MkdirAll(filepath.Join(dir, "dm"), 0o755))
			must(t, os.WriteFile(filepath.Join(dir, "dm/uuid"), []byte(d.uuid+"\n"), 0o644))
		}
		for _, s := range d.slaves {
			must(t, os.WriteFile(filepath.Join(dir, "slaves", s), nil, 0o644))
		}
		must(t, os.MkdirAll(filepath.Join(root, "class/block"), 0o755))
		must(t, os.Symlink(dir, filepath.Join(root, "class/block", name)))
		if d.num != "" {
			must(t, os.MkdirAll(filepath.Join(root, "dev/block"), 0o755))
			must(t, os.Symlink(dir, filepath.Join(root, "dev/block", d.num)))
		}
	}
	return root
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type dev = struct {
	uuid   string
	slaves []string
	num    string
}

func TestDiskEncryption(t *testing.T) {
	cases := []struct {
		name   string
		devs   map[string]dev
		root   string
		status string
		volume string
	}{
		{"lvm on luks2 (this host's layout)", map[string]dev{
			"dm-1":      {uuid: "LVM-abc", slaves: []string{"dm-0"}, num: "254:1"},
			"dm-0":      {uuid: "CRYPT-LUKS2-e04d-nvme0n1p3_crypt", slaves: []string{"nvme0n1p3"}},
			"nvme0n1p3": {},
		}, "254:1", observed, "encrypted"},
		{"plain partition", map[string]dev{"sda2": {num: "8:2"}}, "8:2", observed, "decrypted"},
		{"volume group with one plain pv", map[string]dev{
			"dm-2": {uuid: "LVM-x", slaves: []string{"dm-0", "sdb1"}, num: "254:2"},
			"dm-0": {uuid: "CRYPT-LUKS2-y", slaves: []string{"sda1"}},
			"sda1": {}, "sdb1": {},
		}, "254:2", observed, "decrypted"},
		{"two lvs on one luks (shared lower device)", map[string]dev{
			"md0":  {slaves: []string{"dm-0", "dm-1"}, num: "9:0"},
			"dm-0": {uuid: "LVM-a", slaves: []string{"dm-9"}},
			"dm-1": {uuid: "LVM-b", slaves: []string{"dm-9"}},
			"dm-9": {uuid: "CRYPT-LUKS1-z", slaves: []string{"sda1"}},
			"sda1": {},
		}, "9:0", observed, "encrypted"},
		{"verity only authenticates", map[string]dev{
			"dm-0": {uuid: "CRYPT-VERITY-abc", slaves: []string{"sda3"}, num: "254:0"},
			"sda3": {},
		}, "254:0", observed, "decrypted"},
		{"anonymous device stays unknown", map[string]dev{}, "0:31", unavailable, "unknown"},
		{"missing slave stays unknown", map[string]dev{
			"dm-0": {uuid: "LVM-a", slaves: []string{"gone"}, num: "254:0"},
		}, "254:0", unavailable, "unknown"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := sysfs(t, c.devs)
			d := DiskEncryption{Status: unavailable, Protection: "unknown", Volume: "unknown"}
			readDiskEncryption(&d, root, c.root)
			if d.Status != c.status || d.Volume != c.volume {
				t.Fatalf("got %s/%s, want %s/%s", d.Status, d.Volume, c.status, c.volume)
			}
		})
	}
}
