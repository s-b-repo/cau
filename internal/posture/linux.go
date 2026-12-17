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

// readIPTablesFirewall parses `iptables -S INPUT` (or `iptables-save`) output
// to decide whether legacy x_tables filters inbound traffic.
func readIPTablesFirewall(result *Firewall, rules []byte) {
	text := string(rules)
	if strings.TrimSpace(text) == "" {
		return
	}
	policyDrop := false
	finalDeny := false
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "-P INPUT DROP") || strings.HasPrefix(line, ":INPUT DROP"):
			policyDrop = true
		case strings.HasPrefix(line, "-A INPUT "):
			// Only an unconditional trailing drop/reject counts as a default deny.
			fields := strings.Fields(line)
			if len(fields) == 4 && fields[2] == "-j" && (fields[3] == "DROP" || fields[3] == "REJECT") {
				finalDeny = true
			} else {
				finalDeny = false
			}
		}
	}
	result.Source = "iptables-filter"
	result.Status = observed
	result.Profiles = []FirewallProfile{{Name: "input", Enabled: policyDrop || finalDeny}}
}

// readLinuxMAC reads SELinux, AppArmor and active kernel LSMs under sysRoot.
func readLinuxMAC(sysRoot string) *MACPosture {
	mac := &MACPosture{SELinux: unavailable, AppArmor: unavailable}
	if v, err := readSmall(filepath.Join(sysRoot, "fs/selinux/enforce")); err == nil {
		switch v {
		case "1":
			mac.SELinux = "enforcing"
		case "0":
			mac.SELinux = "permissive"
		}
	} else if _, serr := os.Stat(filepath.Join(sysRoot, "fs/selinux")); os.IsNotExist(serr) {
		mac.SELinux = "disabled"
	}
	if v, err := readSmall(filepath.Join(sysRoot, "module/apparmor/parameters/enabled")); err == nil {
		switch strings.ToUpper(v) {
		case "Y", "1":
			mac.AppArmor = "enabled"
		case "N", "0":
			mac.AppArmor = "disabled"
		}
	}
	if v, err := readSmall(filepath.Join(sysRoot, "kernel/security/lsm")); err == nil && v != "" {
		for _, tok := range strings.Split(v, ",") {
			if tok = strings.TrimSpace(tok); tok != "" {
				mac.LSMs = append(mac.LSMs, tok)
			}
		}
	}
	return mac
}

// readLinuxKernelHardening reads kernel lockdown, Secure Boot state, and
// security-critical hardening sysctls under procRoot and sysRoot.
func readLinuxKernelHardening(procRoot, sysRoot string) *KernelHardening {
	kh := &KernelHardening{
		Lockdown:   unavailable,
		SecureBoot: unavailable,
		Sysctls:    map[string]string{},
	}
	if raw, err := readSmall(filepath.Join(sysRoot, "kernel/security/lockdown")); err == nil && raw != "" {
		// Format: "[none] integrity confidentiality"
		for _, tok := range strings.Fields(raw) {
			if strings.HasPrefix(tok, "[") && strings.HasSuffix(tok, "]") {
				kh.Lockdown = strings.TrimSuffix(strings.TrimPrefix(tok, "["), "]")
				break
			}
		}
	}
	sbPath := filepath.Join(sysRoot, "firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c")
	if buf, err := readSmallBytes(sbPath, 16); err == nil && len(buf) >= 5 {
		if buf[4] == 1 {
			kh.SecureBoot = "enabled"
		} else {
			kh.SecureBoot = "disabled"
		}
	}
	checks := []struct {
		key, rel string
		weak     func(string) bool
	}{
		{"kernel.randomize_va_space", "sys/kernel/randomize_va_space", func(v string) bool { return v != "2" }},
		{"kernel.kptr_restrict", "sys/kernel/kptr_restrict", func(v string) bool { return v == "0" }},
		{"kernel.dmesg_restrict", "sys/kernel/dmesg_restrict", func(v string) bool { return v == "0" }},
		{"kernel.yama.ptrace_scope", "sys/kernel/yama/ptrace_scope", func(v string) bool { return v == "0" }},
		{"kernel.unprivileged_bpf_disabled", "sys/kernel/unprivileged_bpf_disabled", func(v string) bool { return v == "0" }},
		{"fs.protected_symlinks", "sys/fs/protected_symlinks", func(v string) bool { return v != "1" }},
		{"fs.protected_hardlinks", "sys/fs/protected_hardlinks", func(v string) bool { return v != "1" }},
		{"fs.suid_dumpable", "sys/fs/suid_dumpable", func(v string) bool { return v != "0" }},
	}
	for _, c := range checks {
		v, err := readSmall(filepath.Join(procRoot, c.rel))
		if err != nil || v == "" {
			continue
		}
		kh.Sysctls[c.key] = v
		if c.weak(v) {
			kh.WeakenedSysctls = append(kh.WeakenedSysctls, c.key+"="+v)
		}
	}
	return kh
}

func readSmallBytes(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit))
}
