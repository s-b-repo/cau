package targets

import (
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/s-b-repo/cau/internal/safefs"
)

const (
	maxVMsTotal          = 256
	maxVMConfigReadBytes = 2 << 20
)

// VMSharedFolder describes a host directory exposed to a VM guest.
type VMSharedFolder struct {
	Name     string `json:"name,omitempty"`
	HostPath string `json:"host_path"`
	Writable bool   `json:"writable,omitempty"`
}

// VMInstall describes one discovered installed virtual machine or VM storage
// location across VirtualBox, libvirt/QEMU/KVM, and VMware.
type VMInstall struct {
	Hypervisor    string           `json:"hypervisor"`
	Name          string           `json:"name"`
	Dir           string           `json:"dir,omitempty"`
	ConfigPath    string           `json:"config_path,omitempty"`
	SharedFolders []VMSharedFolder `json:"shared_folders,omitempty"`
	DiskPaths     []string         `json:"disk_paths,omitempty"`
}

var (
	vboxMachineNameRe  = regexp.MustCompile(`(?i)<Machine\b[^>]*\bname="([^"]+)"`)
	vboxMachineEntryRe = regexp.MustCompile(`(?i)<MachineEntry\b[^>]*\bsrc="([^"]+)"`)
	vboxDefaultDirRe   = regexp.MustCompile(`(?i)\bdefaultMachineFolder="([^"]+)"`)
	vboxSharedFolderRe = regexp.MustCompile(`(?i)<SharedFolder\b([^>]+)/?>`)
	vboxHardDiskRe     = regexp.MustCompile(`(?i)<HardDisk\b[^>]*\blocation="([^"]+)"`)
	xmlAttrRe          = regexp.MustCompile(`([A-Za-z0-9_:-]+)=["']([^"']*)["']`)

	libvirtNameRe       = regexp.MustCompile(`(?s)<name>([^<]+)</name>`)
	libvirtSourceDirRe  = regexp.MustCompile(`(?i)<source\b[^>]*\bdir=["']([^"']+)["']`)
	libvirtSourceFileRe = regexp.MustCompile(`(?i)<source\b[^>]*\bfile=["']([^"']+)["']`)
)

// DiscoverVMs locates installed VirtualBox, libvirt/QEMU/KVM, and VMware
// virtual machines, their configuration files, disk references, and guest-shared
// host folders. All reads are bounded and read-only.
func DiscoverVMs(opts Options) []VMInstall {
	homes := discoverUserHomes(opts)
	seen := make(map[string]bool)
	var out []VMInstall

	addVM := func(vm VMInstall) {
		if len(out) >= maxVMsTotal {
			return
		}
		key := vm.Hypervisor + "|" + filepath.Clean(vm.ConfigPath) + "|" + filepath.Clean(vm.Dir)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, vm)
	}

	// 1) System libvirt/QEMU domains (/etc/libvirt/qemu/*.xml).
	discoverLibvirtDir(opts.joinHost("etc/libvirt/qemu"), opts, addVM)
	if dirHasVMActivity(opts.joinHost("var/lib/libvirt/images")) {
		addVM(VMInstall{
			Hypervisor: "libvirt",
			Name:       "libvirt-images",
			Dir:        opts.joinHost("var/lib/libvirt/images"),
		})
	}

	for _, u := range homes {
		// 2) VirtualBox (~/.config/VirtualBox/VirtualBox.xml + ~/VirtualBox VMs).
		vboxSearchDirs := []string{filepath.Join(u.abs, "VirtualBox VMs")}
		vboxCfg := filepath.Join(u.abs, ".config", "VirtualBox", "VirtualBox.xml")
		if raw := readBoundedText(vboxCfg); raw != "" {
			if m := vboxDefaultDirRe.FindStringSubmatch(raw); len(m) == 2 && m[1] != "" {
				d := resolveHostMaybeRelative(opts, u.abs, m[1])
				if d != "" {
					vboxSearchDirs = append(vboxSearchDirs, d)
				}
			}
			for _, m := range vboxMachineEntryRe.FindAllStringSubmatch(raw, 128) {
				src := resolveHostMaybeRelative(opts, u.abs, m[1])
				if src != "" {
					if vm, ok := parseVirtualBoxConfig(src); ok {
						addVM(vm)
					}
				}
			}
		}
		for _, base := range vboxSearchDirs {
			discoverVBoxDir(base, addVM)
		}

		// 3) User-session libvirt / GNOME Boxes / common user VM directories.
		discoverLibvirtDir(filepath.Join(u.abs, ".config", "libvirt", "qemu"), opts, addVM)
		for _, imgDir := range []string{
			filepath.Join(u.abs, ".local", "share", "libvirt", "images"),
			filepath.Join(u.abs, ".local", "share", "gnome-boxes", "images"),
		} {
			if dirHasVMActivity(imgDir) {
				addVM(VMInstall{
					Hypervisor: "libvirt",
					Name:       u.name + "-" + filepath.Base(filepath.Dir(imgDir)),
					Dir:        imgDir,
				})
			}
		}

		// 4) VMware Workstation / Player / Fusion.
		vmls := filepath.Join(u.abs, ".vmware", "inventory.vmls")
		if raw := readBoundedText(vmls); raw != "" {
			for _, cfg := range parseVMwareInventory(raw) {
				resolved := resolveHostMaybeRelative(opts, u.abs, cfg)
				if resolved != "" {
					if vm, ok := parseVMwareVMX(resolved); ok {
						addVM(vm)
					}
				}
			}
		}
		for _, vmwareRoot := range []string{
			filepath.Join(u.abs, "vmware"),
			filepath.Join(u.abs, "VMware"),
			filepath.Join(u.abs, "Documents", "Virtual Machines"),
		} {
			discoverVMwareDir(vmwareRoot, addVM)
		}

		// 5) Common user QEMU/KVM/VM directories (~/VMs, ~/vms, ~/VM, ~/qemu, ~/KVM).
		for _, name := range []string{"VMs", "vms", "VM", "qemu", "KVM"} {
			d := filepath.Join(u.abs, name)
			if !dirHasVMActivity(d) {
				continue
			}
			// Check for nested .vbox/.vmx first, otherwise register the directory itself.
			before := len(out)
			discoverVBoxDir(d, addVM)
			discoverVMwareDir(d, addVM)
			if len(out) == before {
				addVM(VMInstall{
					Hypervisor: "qemu",
					Name:       u.name + "-" + name,
					Dir:        d,
				})
			}
		}
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Hypervisor != out[j].Hypervisor {
			return out[i].Hypervisor < out[j].Hypervisor
		}
		if out[i].ConfigPath != out[j].ConfigPath {
			return out[i].ConfigPath < out[j].ConfigPath
		}
		return out[i].Dir < out[j].Dir
	})
	return out
}

// VMWatchDirs returns deduplicated, safe directories to watch for all
// discovered VMs plus hypervisor hook/config directories (like /etc/libvirt/hooks).
func VMWatchDirs(opts Options, vms []VMInstall) []string {
	seen := make(map[string]bool)
	var out []string
	addDir := func(d string) {
		d = filepath.Clean(d)
		if d == "" || seen[d] {
			return
		}
		fi, err := os.Lstat(d)
		if err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
			return
		}
		seen[d] = true
		out = append(out, d)
	}

	// Always watch libvirt hooks and qemu domain XML dirs when present.
	for _, sysRel := range []string{"etc/libvirt/hooks", "etc/libvirt/qemu"} {
		addDir(opts.joinHost(sysRel))
	}

	for _, vm := range vms {
		for _, d := range vm.WatchDirs() {
			addDir(d)
		}
	}
	sort.Strings(out)
	return out
}

// WatchDirs returns the VM's own directory (config + non-disk artifacts) plus
// any safely scoped guest shared folders. Overly broad shared folders (such as
// "/" or "/home/<user>") are excluded from recursive watching and instead
// flagged by the persistence audit.
func (v VMInstall) WatchDirs() []string {
	seen := make(map[string]bool)
	var out []string
	add := func(d string) {
		if d == "" {
			return
		}
		clean := filepath.Clean(d)
		if seen[clean] {
			return
		}
		if fi, err := os.Lstat(clean); err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
			return
		}
		seen[clean] = true
		out = append(out, clean)
	}
	if v.Dir != "" && SafeVMDirectoryWatch(v.Dir) {
		add(v.Dir)
	} else if v.ConfigPath != "" {
		dir := filepath.Dir(v.ConfigPath)
		if SafeVMDirectoryWatch(dir) {
			add(dir)
		}
	}
	for _, sf := range v.SharedFolders {
		if SafeVMSharedFolderWatch(sf.HostPath) {
			add(sf.HostPath)
		}
	}
	sort.Strings(out)
	return out
}

// ScanDirs returns the directories and config files to inspect for on-demand
// `cau scan --vms`.
func (v VMInstall) ScanDirs() []string {
	seen := make(map[string]bool)
	var out []string
	add := func(p string) {
		if p == "" {
			return
		}
		clean := filepath.Clean(p)
		if seen[clean] {
			return
		}
		if _, err := os.Lstat(clean); err != nil {
			return
		}
		seen[clean] = true
		out = append(out, clean)
	}
	if v.Dir != "" && SafeVMDirectoryWatch(v.Dir) {
		add(v.Dir)
	} else if v.ConfigPath != "" {
		add(v.ConfigPath)
	}
	for _, sf := range v.SharedFolders {
		if SafeVMSharedFolderWatch(sf.HostPath) {
			add(sf.HostPath)
		}
	}
	sort.Strings(out)
	return out
}

// SafeVMDirectoryWatch reports whether dir is a bounded VM directory safe to
// watch or scan without accidentally walking the entire host filesystem.
func SafeVMDirectoryWatch(dir string) bool {
	clean := filepath.Clean(dir)
	if !filepath.IsAbs(clean) || clean == "/" {
		return false
	}
	switch clean {
	case "/etc", "/usr", "/var", "/opt", "/srv", "/root", "/home", "/proc", "/sys", "/dev", "/run", "/boot", "/lib", "/lib64", "/bin", "/sbin":
		return false
	}
	if strings.HasPrefix(clean, "/home/") {
		rest := strings.TrimPrefix(clean, "/home/")
		if !strings.Contains(rest, "/") {
			return false // direct user home root
		}
	}
	return true
}

// SafeVMSharedFolderWatch reports whether a VM guest shared folder path is
// narrow enough to recursively watch and scan without pulling in the whole host
// root or a user's entire home directory.
func SafeVMSharedFolderWatch(hostPath string) bool {
	if !SafeVMDirectoryWatch(hostPath) {
		return false
	}
	clean := filepath.Clean(hostPath)
	if IsSensitiveHostShare(clean) {
		return false
	}
	return true
}

// IsSensitiveHostShare reports whether a VM shared folder exposes a critical
// host directory (/, /etc, /root, /boot, /usr, /var, or ~/.ssh) to a guest.
func IsSensitiveHostShare(hostPath string) bool {
	clean := filepath.Clean(hostPath)
	if clean == "/" || clean == "/etc" || clean == "/root" || clean == "/boot" ||
		clean == "/usr" || clean == "/var" || clean == "/lib" || clean == "/lib64" ||
		clean == "/sbin" || clean == "/bin" || clean == "/proc" || clean == "/sys" {
		return true
	}
	for _, pre := range []string{"/etc/", "/boot/", "/root/.ssh"} {
		if strings.HasPrefix(clean, pre) {
			return true
		}
	}
	if strings.HasSuffix(clean, "/.ssh") || strings.Contains(clean, "/.ssh/") {
		return true
	}
	return false
}

func discoverVBoxDir(base string, add func(VMInstall)) {
	entries, err := os.ReadDir(base)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.Type()&os.ModeSymlink != 0 {
			continue
		}
		if !e.IsDir() {
			if strings.EqualFold(filepath.Ext(e.Name()), ".vbox") {
				if vm, ok := parseVirtualBoxConfig(filepath.Join(base, e.Name())); ok {
					add(vm)
				}
			}
			continue
		}
		sub := filepath.Join(base, e.Name())
		subEntries, err := os.ReadDir(sub)
		if err != nil { // audit:ok skip unreadable VM subdirectory during best-effort discovery
			continue
		}
		for _, se := range subEntries {
			if se.IsDir() || se.Type()&os.ModeSymlink != 0 {
				continue
			}
			if strings.EqualFold(filepath.Ext(se.Name()), ".vbox") {
				if vm, ok := parseVirtualBoxConfig(filepath.Join(sub, se.Name())); ok {
					add(vm)
				}
			}
		}
	}
}

func parseVirtualBoxConfig(path string) (VMInstall, bool) {
	raw := readBoundedText(path)
	if raw == "" {
		return VMInstall{}, false
	}
	dir := filepath.Dir(path)
	name := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	if m := vboxMachineNameRe.FindStringSubmatch(raw); len(m) == 2 && m[1] != "" {
		name = m[1]
	}
	vm := VMInstall{
		Hypervisor: "virtualbox",
		Name:       name,
		Dir:        dir,
		ConfigPath: filepath.Clean(path),
	}
	for _, m := range vboxSharedFolderRe.FindAllStringSubmatch(raw, 64) {
		attrs := parseXMLAttrs(m[1])
		hp := strings.TrimSpace(attrs["hostpath"])
		if hp == "" {
			continue
		}
		writable := strings.EqualFold(attrs["writable"], "true")
		vm.SharedFolders = append(vm.SharedFolders, VMSharedFolder{
			Name:     attrs["name"],
			HostPath: filepath.Clean(hp),
			Writable: writable,
		})
	}
	for _, m := range vboxHardDiskRe.FindAllStringSubmatch(raw, 32) {
		loc := strings.TrimSpace(m[1])
		if loc == "" {
			continue
		}
		if !filepath.IsAbs(loc) {
			loc = filepath.Join(dir, loc)
		}
		vm.DiskPaths = append(vm.DiskPaths, filepath.Clean(loc))
	}
	return vm, true
}

func discoverLibvirtDir(dir string, opts Options, add func(VMInstall)) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() || e.Type()&os.ModeSymlink != 0 {
			continue
		}
		if !strings.EqualFold(filepath.Ext(e.Name()), ".xml") {
			continue
		}
		p := filepath.Join(dir, e.Name())
		if vm, ok := parseLibvirtDomainXML(p, opts); ok {
			add(vm)
		}
	}
}

func parseLibvirtDomainXML(path string, opts Options) (VMInstall, bool) {
	raw := readBoundedText(path)
	if raw == "" || !strings.Contains(raw, "<domain") {
		return VMInstall{}, false
	}
	name := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	if m := libvirtNameRe.FindStringSubmatch(raw); len(m) == 2 {
		if trimmed := strings.TrimSpace(m[1]); trimmed != "" {
			name = trimmed
		}
	}
	vm := VMInstall{
		Hypervisor: "libvirt",
		Name:       name,
		ConfigPath: filepath.Clean(path),
	}
	for _, m := range libvirtSourceDirRe.FindAllStringSubmatch(raw, 64) {
		hp := resolveHostMaybeRelative(opts, "", m[1])
		if hp != "" {
			vm.SharedFolders = append(vm.SharedFolders, VMSharedFolder{
				HostPath: hp,
				Writable: true,
			})
		}
	}
	for _, m := range libvirtSourceFileRe.FindAllStringSubmatch(raw, 32) {
		dp := resolveHostMaybeRelative(opts, "", m[1])
		if dp != "" {
			vm.DiskPaths = append(vm.DiskPaths, dp)
		}
	}
	return vm, true
}

func discoverVMwareDir(base string, add func(VMInstall)) {
	entries, err := os.ReadDir(base)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.Type()&os.ModeSymlink != 0 {
			continue
		}
		if !e.IsDir() {
			if strings.EqualFold(filepath.Ext(e.Name()), ".vmx") {
				if vm, ok := parseVMwareVMX(filepath.Join(base, e.Name())); ok {
					add(vm)
				}
			}
			continue
		}
		sub := filepath.Join(base, e.Name())
		subEntries, err := os.ReadDir(sub)
		if err != nil { // audit:ok skip unreadable VM subdirectory during best-effort discovery
			continue
		}
		for _, se := range subEntries {
			if se.IsDir() || se.Type()&os.ModeSymlink != 0 {
				continue
			}
			if strings.EqualFold(filepath.Ext(se.Name()), ".vmx") {
				if vm, ok := parseVMwareVMX(filepath.Join(sub, se.Name())); ok {
					add(vm)
				}
			}
		}
	}
}

func parseVMwareInventory(raw string) []string {
	var out []string
	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimSpace(rawLine)
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:eq]))
		if !strings.HasSuffix(key, ".config") {
			continue
		}
		val := strings.Trim(strings.TrimSpace(line[eq+1:]), `"`)
		if val != "" && strings.HasSuffix(strings.ToLower(val), ".vmx") {
			out = append(out, val)
		}
	}
	return out
}

func parseVMwareVMX(path string) (VMInstall, bool) {
	raw := readBoundedText(path)
	if raw == "" {
		return VMInstall{}, false
	}
	dir := filepath.Dir(path)
	name := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	vm := VMInstall{
		Hypervisor: "vmware",
		Name:       name,
		Dir:        dir,
		ConfigPath: filepath.Clean(path),
	}
	sfPath := map[string]string{}
	sfGuest := map[string]string{}
	sfWrite := map[string]bool{}

	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		keyLower := strings.ToLower(key)
		val := strings.Trim(strings.TrimSpace(line[eq+1:]), `"`)
		if val == "" {
			continue
		}
		switch {
		case keyLower == "displayname":
			vm.Name = val
		case strings.HasPrefix(keyLower, "sharedfolder") && strings.HasSuffix(keyLower, ".hostpath"):
			prefix := strings.TrimSuffix(keyLower, ".hostpath")
			sfPath[prefix] = filepath.Clean(val)
		case strings.HasPrefix(keyLower, "sharedfolder") && strings.HasSuffix(keyLower, ".guestname"):
			prefix := strings.TrimSuffix(keyLower, ".guestname")
			sfGuest[prefix] = val
		case strings.HasPrefix(keyLower, "sharedfolder") && strings.HasSuffix(keyLower, ".writeaccess"):
			prefix := strings.TrimSuffix(keyLower, ".writeaccess")
			sfWrite[prefix] = strings.EqualFold(val, "true")
		case strings.HasSuffix(keyLower, ".filename") && strings.HasSuffix(strings.ToLower(val), ".vmdk"):
			dp := val
			if !filepath.IsAbs(dp) {
				dp = filepath.Join(dir, dp)
			}
			vm.DiskPaths = append(vm.DiskPaths, filepath.Clean(dp))
		}
	}
	prefixes := make([]string, 0, len(sfPath))
	for k := range sfPath {
		prefixes = append(prefixes, k)
	}
	sort.Strings(prefixes)
	for _, k := range prefixes {
		vm.SharedFolders = append(vm.SharedFolders, VMSharedFolder{
			Name:     sfGuest[k],
			HostPath: sfPath[k],
			Writable: sfWrite[k],
		})
	}
	return vm, true
}

func dirHasVMActivity(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil { // audit:ok absent or unreadable optional VM directory is not active
		return false
	}
	limit := min(len(entries), 128)
	for i := 0; i < limit; i++ {
		e := entries[i]
		if e.Type()&os.ModeSymlink != 0 {
			continue
		}
		if e.IsDir() {
			// Check one level down for VM files.
			sub, err := os.ReadDir(filepath.Join(dir, e.Name()))
			if err != nil { // audit:ok skip unreadable VM subdirectory
				continue
			}
			for j := 0; j < min(len(sub), 32); j++ {
				if isVMArtifactFile(sub[j].Name()) {
					return true
				}
			}
			continue
		}
		if isVMArtifactFile(e.Name()) {
			return true
		}
	}
	return false
}

func isVMArtifactFile(name string) bool {
	ext := strings.ToLower(filepath.Ext(name))
	if vmDiskBlobExts[ext] || rawDiskBlobExts[ext] {
		return true
	}
	switch ext {
	case ".vbox", ".vmx", ".ovf", ".xml":
		return true
	}
	return false
}

func parseXMLAttrs(raw string) map[string]string {
	out := make(map[string]string)
	for _, m := range xmlAttrRe.FindAllStringSubmatch(raw, 16) {
		out[strings.ToLower(m[1])] = m[2]
	}
	return out
}

func readBoundedText(path string) string {
	f, fi, err := safefs.OpenNoFollow(path)
	if err != nil || fi.Size() > maxVMConfigReadBytes {
		if f != nil {
			f.Close()
		}
		return ""
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxVMConfigReadBytes))
	if err != nil { // audit:ok best-effort bounded VM config read
		return ""
	}
	return string(b)
}

func resolveHostMaybeRelative(opts Options, base, p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if !filepath.IsAbs(p) {
		if base == "" {
			return ""
		}
		return filepath.Clean(filepath.Join(base, p))
	}
	if !opts.isLiveHost() {
		clean := filepath.Clean(p)
		if strings.HasPrefix(clean, opts.hostRoot()+string(filepath.Separator)) || clean == opts.hostRoot() {
			return clean
		}
		return opts.joinHost(clean)
	}
	return filepath.Clean(p)
}
