package posture

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// The Linux readers are plain functions of their inputs (the nft JSON
// ruleset, a mountinfo stream and a sysfs tree) so they are testable on any
// host; read_linux.go supplies the live inputs.

// readNftablesFirewall reports whether inbound traffic is filtered: an input
// base chain whose policy drops, or whose last rule drops or rejects
// unconditionally. A stray "ct state invalid drop" alone does not make a
// firewall. ownTable is CAU's own block table, whose peer drops are not the
// host's firewall. legacyLoaded says the legacy x_tables filter is in use,
// which the nft ruleset does not show, so finding nothing is then incomplete
// rather than "disabled".
func readNftablesFirewall(result *Firewall, ruleset []byte, ownTable string, legacyLoaded bool) {
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(ruleset, &doc); err != nil || doc.Nftables == nil {
		return
	}
	type chainKey struct{ family, table, name string }
	type chain struct {
		policy string
		last   []map[string]json.RawMessage
	}
	inputs := map[chainKey]*chain{}
	var rules []struct {
		key  chainKey
		expr []map[string]json.RawMessage
	}
	for _, item := range doc.Nftables {
		if raw, ok := item["chain"]; ok {
			var c struct{ Family, Table, Name, Hook, Policy string }
			if json.Unmarshal(raw, &c) != nil || c.Hook != "input" || c.Table == ownTable && c.Family == "inet" {
				continue
			}
			switch c.Family {
			case "ip", "ip6", "inet":
				inputs[chainKey{c.Family, c.Table, c.Name}] = &chain{policy: c.Policy}
			}
		}
		if raw, ok := item["rule"]; ok {
			var r struct {
				Family, Table, Chain string
				Expr                 []map[string]json.RawMessage
			}
			if json.Unmarshal(raw, &r) == nil {
				rules = append(rules, struct {
					key  chainKey
					expr []map[string]json.RawMessage
				}{chainKey{r.Family, r.Table, r.Chain}, r.Expr})
			}
		}
	}
	// The JSON lists a chain's rules in order, so the last one seen is the
	// chain's final verdict.
	for _, r := range rules {
		if c := inputs[r.key]; c != nil {
			c.last = r.expr
		}
	}
	enabled := false
	for _, c := range inputs {
		if c.policy == "drop" || unconditionalDeny(c.last) {
			enabled = true
		}
	}
	if !enabled && legacyLoaded {
		result.Status = partial
		return
	}
	result.Status = observed
	result.Profiles = []FirewallProfile{{Name: "input", Enabled: enabled}}
}

func unconditionalDeny(expr []map[string]json.RawMessage) bool {
	verdict := false
	for _, e := range expr {
		for k := range e {
			switch k {
			case "counter", "log":
			case "drop", "reject":
				verdict = true
			default:
				return false
			}
		}
	}
	return verdict
}

// encryptingTargets are the dm-crypt UUID prefixes cryptsetup gives an
// encrypted mapping. CRYPT-VERITY and CRYPT-INTEGRITY share the CRYPT- prefix
// but only authenticate, so they are not in the list.
var encryptingTargets = []string{"CRYPT-LUKS1-", "CRYPT-LUKS2-", "CRYPT-PLAIN-", "CRYPT-BITLK-", "CRYPT-TCRYPT-", "CRYPT-FVAULT2-"}

// rootDevice returns the major:minor and source of the filesystem mounted at
// /, from mountinfo. The last entry wins, as it is the one on top.
func rootDevice(mountinfo io.Reader) (majMin, source string, ok bool) {
	s := bufio.NewScanner(io.LimitReader(mountinfo, 8<<20))
	s.Buffer(make([]byte, 64<<10), 1<<20)
	for s.Scan() {
		pre, post, found := strings.Cut(s.Text(), " - ")
		f, g := strings.Fields(pre), strings.Fields(post)
		if !found || len(f) < 5 || len(g) < 2 || f[4] != "/" {
			continue
		}
		majMin, source, ok = f[2], g[1], true
	}
	// A read that stopped early may have missed the mount on top.
	if s.Err() != nil {
		return "", "", false
	}
	return majMin, source, ok
}

// readDiskEncryption follows the root block device down through its
// device-mapper, LVM and RAID layers in sysfs. The volume counts as encrypted
// only when every path to a physical device passes through an encrypting
// mapping: one plain physical volume in the group leaves data in the clear.
func readDiskEncryption(result *DiskEncryption, sysRoot, majMin string) {
	if majMin == "" || strings.HasPrefix(majMin, "0:") {
		return // no backing block device: tmpfs, overlay, network or an unresolved btrfs
	}
	dev, err := filepath.EvalSymlinks(filepath.Join(sysRoot, "dev/block", majMin))
	if err != nil {
		return
	}
	encrypted, complete := blockEncrypted(sysRoot, dev, 0)
	if !complete {
		return
	}
	result.Status = observed
	if encrypted {
		result.Protection, result.Volume = "on", "encrypted"
	} else {
		result.Protection, result.Volume = "off", "decrypted"
	}
}

const maxBlockDepth = 16

// The depth bound stops a malformed tree; a device shared by two branches (two
// logical volumes on one LUKS mapping) is simply judged twice.
func blockEncrypted(sysRoot, dev string, depth int) (encrypted, complete bool) {
	if depth > maxBlockDepth {
		return false, false
	}
	if uuid, err := readSmall(filepath.Join(dev, "dm/uuid")); err == nil {
		for _, p := range encryptingTargets {
			if strings.HasPrefix(uuid, p) {
				return true, true
			}
		}
	}
	slaves, err := os.ReadDir(filepath.Join(dev, "slaves"))
	if err != nil && !os.IsNotExist(err) {
		return false, false
	}
	if len(slaves) == 0 {
		return false, true // a physical device or partition, reached without encryption
	}
	for _, s := range slaves {
		next, err := filepath.EvalSymlinks(filepath.Join(sysRoot, "class/block", s.Name()))
		if err != nil {
			return false, false
		}
		enc, ok := blockEncrypted(sysRoot, next, depth+1)
		if !ok {
			return false, false
		}
		if !enc {
			return false, true
		}
	}
	return true, true
}

func readSmall(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 4<<10))
	return strings.TrimSpace(string(b)), err
}
