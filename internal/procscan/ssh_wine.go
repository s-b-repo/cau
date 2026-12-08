package procscan

import (
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/s-b-repo/cau/internal/targets"
	"github.com/s-b-repo/cau/scanner/linuxpkg"
)

var tunnelTools = map[string]bool{
	"chisel": true, "ligolo": true, "ligolo-ng": true,
	"frpc": true, "frps": true, "bore": true, "rathole": true,
	"gost": true, "ngrok": true, "cloudflared": true, "sshuttle": true,
	"iodine": true, "dnscat": true, "dnscat2": true,
}

var sshClientComms = map[string]bool{
	"ssh": true, "autossh": true, "scp": true, "sftp": true,
	"rsync": true, "git": true, "git-remote-ssh": true, "mosh": true,
	"mosh-client": true, "sshfs": true, "ansible": true, "rclone": true,
	"borg": true, "restic": true,
}

var sshAgentIgnoreComms = map[string]bool{
	"sshd": true, "sshd-session": true, "sudo": true, "su": true,
	"login": true, "systemd": true, "polkitd": true, "ssh-agent": true,
	"gnome-keyring-d": true,
}

var wineExeBases = map[string]bool{
	"wine": true, "wine64": true, "wine-preloader": true,
	"wine64-preloader": true, "wineserver": true, "proton": true,
}

var credTargetComms = map[string]bool{
	"sshd": true, "sshd-session": true, "ssh-agent": true, "gpg-agent": true,
	"sudo": true, "passwd": true, "login": true, "polkitd": true,
	"su": true, "unix_chkpwd": true,
}

var winePayloadExts = map[string]bool{
	".exe": true, ".dll": true, ".bat": true, ".cmd": true, ".ps1": true,
	".vbs": true, ".vbe": true, ".js": true, ".jse": true, ".hta": true,
	".msi": true, ".scr": true, ".lnk": true, ".cpl": true, ".com": true,
}

var wineLOLBinPatterns = []struct {
	name   string
	re     *regexp.Regexp
	tech   string
	detail string
}{
	{
		name:   "powershell-stager",
		re:     regexp.MustCompile(`(?i)\b(?:powershell|pwsh)(?:\.exe)?\b.*(?:-e(?:nc(?:odedcommand)?)?\s+[A-Za-z0-9+/=]{16,}|downloadstring|invoke-expression|\biex\b|-w(?:indowstyle)?\s+hidden|-nop(?:rofile)?)`),
		tech:   techPowerShell,
		detail: "Wine is running an obfuscated or download-cradle PowerShell command",
	},
	{
		name:   "cmd-stager",
		re:     regexp.MustCompile(`(?i)\bcmd(?:\.exe)?\s+/c\s+.*(?:\bpowershell\b|\bcertutil\b|\bmshta\b|\bbitsadmin\b|\brundll32\b|\bregsvr32\b|\bcurl\b|\bwget\b)`),
		tech:   techLOLBin,
		detail: "Wine is running cmd.exe /c chained to a Windows living-off-the-land stager",
	},
	{
		name:   "mshta-remote",
		re:     regexp.MustCompile(`(?i)\bmshta(?:\.exe)?\b.*(?:https?://|javascript:|vbscript:)`),
		tech:   techLOLBin,
		detail: "Wine is executing a remote or script payload through mshta.exe",
	},
	{
		name:   "regsvr32-squiblydoo",
		re:     regexp.MustCompile(`(?i)\bregsvr32(?:\.exe)?\b.*(?:/i:https?://|scrobj\.dll)`),
		tech:   techLOLBin,
		detail: "Wine is executing a remote scriptlet through regsvr32.exe",
	},
	{
		name:   "certutil-fetch",
		re:     regexp.MustCompile(`(?i)\bcertutil(?:\.exe)?\b.*(?:-urlcache|-decode\b)`),
		tech:   techLOLBin,
		detail: "Wine is downloading or decoding a payload through certutil.exe",
	},
	{
		name:   "rundll32-suspect",
		re:     regexp.MustCompile(`(?i)\brundll32(?:\.exe)?\b.*(?:javascript:|https?://|\\tmp\\|/tmp/|/dev/shm/)`),
		tech:   techLOLBin,
		detail: "Wine is invoking rundll32.exe against a script or dropzone payload",
	},
	{
		name:   "msiexec-remote",
		re:     regexp.MustCompile(`(?i)\bmsiexec(?:\.exe)?\b.*(?:/q|/quiet).*(?:https?://)`),
		tech:   techLOLBin,
		detail: "Wine is silently installing a remote MSI package through msiexec.exe",
	},
}

func isTunnelTool(comm string) bool { return tunnelTools[strings.ToLower(comm)] }

func isSSHClient(comm string) bool { return sshClientComms[strings.ToLower(comm)] }

// isWineRuntime reports whether a process is running inside Wine or Proton.
// Wine rewrites /proc/<pid>/comm to the Windows executable name (e.g.
// "payload.exe"), while /proc/<pid>/exe still points to wine64-preloader or
// wine, so checking both exe and comm catches every Wine guest process.
func isWineRuntime(comm, exe string) bool {
	if wineExeBases[strings.ToLower(comm)] {
		return true
	}
	cleanExe := strings.TrimSuffix(exe, " (deleted)")
	if cleanExe == "" {
		return false
	}
	eb := strings.ToLower(baseName(cleanExe))
	if wineExeBases[eb] {
		return true
	}
	lowerExe := strings.ToLower(cleanExe)
	if (strings.Contains(lowerExe, "/wine/") || strings.Contains(lowerExe, "/proton")) &&
		(strings.HasPrefix(eb, "wine") || eb == "proton") {
		return true
	}
	return false
}

// sshFindings detects covert SSH tunnels, tunneling implants, rogue sshd
// instances, and SSH agent socket hijacking.
func sshFindings(rp rawProc) []Finding {
	var out []Finding
	cleanExe := strings.TrimSuffix(rp.exeTarget, " (deleted)")
	exeBase := strings.ToLower(baseName(cleanExe))
	commLower := strings.ToLower(rp.comm)
	args := strings.Fields(rp.cmdline)

	// 1) Covert SSH tunneling via ssh / autossh.
	if commLower == "ssh" || commLower == "autossh" || exeBase == "ssh" || exeBase == "autossh" {
		out = append(out, sshTunnelFindings(rp, cleanExe, args)...)
	}

	// 2) Dedicated tunneling implants (chisel, ligolo, frpc, bore, gost, etc.).
	if isTunnelTool(commLower) || isTunnelTool(exeBase) {
		switch {
		case cleanExe != "" && suspiciousPath(cleanExe):
			out = append(out, Finding{
				Class: "procscan.ssh.tunnel-tool", Score: 8, Technique: techSSHTunnel,
				Detail:   "a covert network tunneling tool is running from a world-writable or hidden path",
				Evidence: trunc(cleanExe+" "+rp.cmdline, 160),
			})
		case cleanExe != "" && !systemExePath(cleanExe):
			out = append(out, Finding{
				Class: "procscan.ssh.tunnel-tool", Score: 6, Technique: techSSHTunnel,
				Detail:   "a non-system network tunneling tool is running",
				Evidence: trunc(cleanExe+" "+rp.cmdline, 160),
			})
		}
	}

	// 3) Rogue sshd instance using a non-system config or weakened CLI overrides.
	if commLower == "sshd" || exeBase == "sshd" {
		out = append(out, rogueSSHDFindings(args)...)
	}

	// 4) SSH_AUTH_SOCK hijacking.
	if rp.sshAuthSock != "" {
		out = append(out, sshAgentHijackFindings(rp, cleanExe)...)
	}

	return out
}

func sshTunnelFindings(rp rawProc, cleanExe string, args []string) []Finding {
	var out []Finding
	var hasReverse, hasDynamic, hasTun, hasHeadless, hasEvasion bool
	var proxyCmd string

	for i := 1; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if !strings.HasPrefix(a, "-") || len(a) < 2 {
			continue
		}
		// Walk clustered short flags like -fNR or -fND.
		for j := 1; j < len(a); j++ {
			ch := a[j]
			switch ch {
			case 'R':
				hasReverse = true
				j = len(a) // rest of token or next arg is bind spec
			case 'D':
				hasDynamic = true
				j = len(a)
			case 'w':
				hasTun = true
				j = len(a)
			case 'N', 'f':
				hasHeadless = true
			case 'o':
				optVal := a[j+1:]
				if optVal == "" && i+1 < len(args) {
					i++
					optVal = args[i]
				}
				lowerOpt := strings.ToLower(optVal)
				if strings.Contains(lowerOpt, "stricthostkeychecking=no") ||
					strings.Contains(lowerOpt, "userknownhostsfile=/dev/null") ||
					strings.Contains(lowerOpt, "gatewayports=yes") {
					hasEvasion = true
				}
				if strings.HasPrefix(lowerOpt, "proxycommand=") {
					proxyCmd = optVal[len("proxycommand="):]
				}
				j = len(a)
			case 'L', 'W', 'i', 'p', 'l', 'F', 'b', 'c', 'E', 'J', 'S', 'm', 'O', 'Q', 'B', 'I', 'M':
				j = len(a) // option takes an argument
			}
		}
	}

	if proxyCmd != "" {
		hostile := suspiciousPath(proxyCmd)
		if !hostile {
			for _, f := range linuxpkg.ScanText("cmdline", proxyCmd) {
				if f.Score >= 8 {
					hostile = true
					break
				}
			}
		}
		if hostile {
			out = append(out, Finding{
				Class: "procscan.ssh.proxy-command", Score: 8, Technique: techSSHTunnel,
				Detail:   "ssh ProxyCommand executes a hostile or dropzone command",
				Evidence: trunc(proxyCmd, 160),
			})
		}
	}

	if hasReverse || hasTun {
		score := 5
		if hasHeadless || hasEvasion || strings.ToLower(rp.comm) == "autossh" || (cleanExe != "" && !systemExePath(cleanExe)) {
			score = 8
		}
		out = append(out, Finding{
			Class: "procscan.ssh.covert-tunnel", Score: score, Technique: techSSHTunnel,
			Detail:   "ssh holds a reverse port forward or tun/tap VPN tunnel",
			Evidence: trunc(rp.cmdline, 160),
		})
	} else if hasDynamic {
		score := 4
		if hasEvasion || (cleanExe != "" && !systemExePath(cleanExe)) {
			score = 8
		} else if hasHeadless {
			score = 5
		}
		out = append(out, Finding{
			Class: "procscan.ssh.socks-tunnel", Score: score, Technique: techSSHTunnel,
			Detail:   "ssh is running a dynamic SOCKS proxy tunnel (-D)",
			Evidence: trunc(rp.cmdline, 160),
		})
	}
	return out
}

func rogueSSHDFindings(args []string) []Finding {
	var out []Finding
	for i := 1; i < len(args); i++ {
		a := args[i]
		if a == "-f" && i+1 < len(args) {
			cfg := args[i+1]
			i++
			if !strings.HasPrefix(cfg, "/etc/ssh/") && !strings.HasPrefix(cfg, "/usr/") {
				out = append(out, Finding{
					Class: "procscan.ssh.rogue-sshd", Score: 8, Technique: techSSHService,
					Detail:   "sshd was started with a configuration file outside /etc/ssh",
					Evidence: "-f " + trunc(cfg, 140),
				})
			}
		} else if strings.HasPrefix(a, "-f") && len(a) > 2 {
			cfg := a[2:]
			if !strings.HasPrefix(cfg, "/etc/ssh/") && !strings.HasPrefix(cfg, "/usr/") {
				out = append(out, Finding{
					Class: "procscan.ssh.rogue-sshd", Score: 8, Technique: techSSHService,
					Detail:   "sshd was started with a configuration file outside /etc/ssh",
					Evidence: trunc(a, 140),
				})
			}
		} else if a == "-o" && i+1 < len(args) {
			opt := args[i+1]
			i++
			if f, ok := checkRogueSSHDOption(opt); ok {
				out = append(out, f)
			}
		} else if strings.HasPrefix(a, "-o") && len(a) > 2 {
			if f, ok := checkRogueSSHDOption(a[2:]); ok {
				out = append(out, f)
			}
		}
	}
	return out
}

func checkRogueSSHDOption(opt string) (Finding, bool) {
	lower := strings.ToLower(opt)
	if strings.Contains(lower, "permitemptypasswords=yes") {
		return Finding{
			Class: "procscan.ssh.rogue-sshd", Score: 8, Technique: techSSHService,
			Detail:   "sshd command line enables empty password authentication",
			Evidence: "-o " + trunc(opt, 140),
		}, true
	}
	if strings.HasPrefix(lower, "authorizedkeysfile=") || strings.HasPrefix(lower, "authorizedkeyscommand=") {
		val := opt[strings.IndexByte(opt, '=')+1:]
		if suspiciousPath(val) {
			return Finding{
				Class: "procscan.ssh.rogue-sshd", Score: 8, Technique: techSSHService,
				Detail:   "sshd command line points authorized keys at a world-writable or hidden path",
				Evidence: "-o " + trunc(opt, 140),
			}, true
		}
	}
	return Finding{}, false
}

func sshAgentHijackFindings(rp rawProc, cleanExe string) []Finding {
	sock := rp.sshAuthSock
	if strings.HasPrefix(sock, "/dev/shm/") || strings.HasPrefix(sock, "/run/shm/") {
		return []Finding{{
			Class: "procscan.ssh.agent-hijack", Score: 8, Technique: techSSHAgent,
			Detail:   "process SSH_AUTH_SOCK points into shared memory (/dev/shm)",
			Evidence: trunc(sock, 160),
		}}
	}
	if !rp.hasUID || !rp.hasSSHSockUID || rp.sshAuthSockUID == rp.ruid {
		return nil
	}
	if sshAgentIgnoreComms[rp.comm] {
		return nil
	}
	// A non-root process referencing another user's agent socket, or a root
	// shell/interpreter/non-system process hijacking another user's ssh-agent.
	if rp.ruid != 0 || isInterpreter(rp.comm) || (cleanExe != "" && !systemExePath(cleanExe)) {
		return []Finding{{
			Class: "procscan.ssh.agent-hijack", Score: 8, Technique: techSSHAgent,
			Detail:   "process references an SSH_AUTH_SOCK owned by a different user (SSH agent hijacking)",
			Evidence: "ruid=" + strconv.Itoa(rp.ruid) + " sock_uid=" + strconv.Itoa(rp.sshAuthSockUID) + " sock=" + trunc(sock, 120),
		}}
	}
	return nil
}

// wineFindings inspects processes running under Wine or Proton for Windows
// malware execution shapes (dropzone PEs, Windows LOLBin stagers, mapped
// dropzone/deleted DLLs/EXEs) and extracts the real Linux paths of Windows
// payloads so higher layers (cau defend) can scan them with all file detectors.
func wineFindings(rp rawProc) ([]Finding, []string) {
	if !isWineRuntime(rp.comm, rp.exeTarget) {
		return nil, nil
	}
	var out []Finding
	payloadSet := make(map[string]struct{})
	addPayload := func(p string) {
		p = filepath.Clean(p)
		if !filepath.IsAbs(p) || len(payloadSet) >= 16 {
			return
		}
		if isWineSystemBinary(p) {
			return
		}
		payloadSet[p] = struct{}{}
	}

	prefix := rp.winePrefix
	if prefix == "" && rp.homeDir != "" {
		prefix = filepath.Join(rp.homeDir, ".wine")
	}

	// 1) Extract Windows payload paths from cmdline and detect dropzone execution.
	dropzoneHit := ""
	for _, tok := range strings.Fields(rp.cmdline) {
		cleanTok := strings.Trim(tok, `"'`)
		if !hasWinePayloadExt(cleanTok) {
			continue
		}
		linuxPath := resolveWinePath(cleanTok, prefix)
		if linuxPath != "" {
			addPayload(linuxPath)
		}
		if dropzoneHit == "" && (isWineDropzone(cleanTok) || (linuxPath != "" && isWineDropzone(linuxPath))) {
			dropzoneHit = cleanTok
		}
	}
	if dropzoneHit != "" {
		out = append(out, Finding{
			Class: "procscan.wine.dropzone-exec", Score: 8, Technique: techWinExec,
			Detail:   "Wine is executing a Windows executable or script from a world-writable or hidden dropzone",
			Evidence: trunc(dropzoneHit, 160),
		})
	}

	// 2) Windows LOLBin stager command lines under Wine.
	for _, pat := range wineLOLBinPatterns {
		if pat.re.MatchString(rp.cmdline) {
			out = append(out, Finding{
				Class: "procscan.wine.lolbin", Score: 8, Technique: pat.tech,
				Detail:   pat.detail,
				Evidence: trunc(rp.cmdline, 160),
			})
			break
		}
	}

	// 3) Mapped Windows PEs/DLLs in /proc/<pid>/maps.
	var suspiciousMapped string
	for _, lib := range rp.libs {
		base := strings.TrimSuffix(lib, " (deleted)")
		ext := strings.ToLower(filepath.Ext(base))
		if ext != ".exe" && ext != ".dll" {
			continue
		}
		if !strings.HasSuffix(lib, " (deleted)") {
			addPayload(base)
		}
		if suspiciousMapped == "" && (strings.HasSuffix(lib, " (deleted)") || isWineDropzone(base)) {
			suspiciousMapped = lib
		}
	}
	if suspiciousMapped != "" {
		out = append(out, Finding{
			Class: "procscan.wine.mapped-suspicious-pe", Score: 8, Technique: techProcInject,
			Detail:   "Wine has a Windows PE or DLL mapped from a dropzone or deleted file",
			Evidence: trunc(suspiciousMapped, 160),
		})
	}

	// 4) Suspicious WINEDLLOVERRIDES pointing into dropzones or hidden paths.
	if rp.wineDllOverrides != "" {
		norm := strings.ToLower(strings.ReplaceAll(rp.wineDllOverrides, `\`, `/`))
		if strings.Contains(norm, "/tmp/") || strings.Contains(norm, "/var/tmp/") ||
			strings.Contains(norm, "/dev/shm/") || strings.Contains(norm, "z:/tmp/") {
			out = append(out, Finding{
				Class: "procscan.wine.dll-override", Score: 8, Technique: techDLLHijack,
				Detail:   "Wine process sets WINEDLLOVERRIDES pointing into a world-writable dropzone",
				Evidence: trunc(rp.wineDllOverrides, 160),
			})
		}
	}

	payloads := make([]string, 0, len(payloadSet))
	for p := range payloadSet {
		payloads = append(payloads, p)
	}
	sort.Strings(payloads)
	return out, payloads
}

func hasWinePayloadExt(s string) bool {
	ext := strings.ToLower(filepath.Ext(strings.ReplaceAll(s, `\`, `/`)))
	return winePayloadExts[ext]
}

// resolveWinePath maps Windows drive paths used under Wine (Z:\... -> /...,
// C:\... -> <WINEPREFIX>/drive_c/..., and arbitrary dosdevices drive letters
// such as D:\... mapped to external storage) and POSIX paths to Linux paths.
func resolveWinePath(tok, prefix string) string {
	return targets.ResolveWinePath(tok, prefix)
}

func isWineDropzone(p string) bool {
	norm := strings.ToLower(strings.ReplaceAll(p, `\`, `/`))
	if strings.HasPrefix(norm, "z:/") {
		norm = norm[2:]
	}
	for _, pre := range []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/"} {
		if strings.HasPrefix(norm, pre) {
			return true
		}
	}
	if strings.Contains(norm, "/appdata/local/temp/") || strings.Contains(norm, "/windows/temp/") {
		return true
	}
	// Hidden directories outside normal Wine/Steam/Flatpak user prefixes.
	if strings.Contains(norm, "/.") {
		for _, allowed := range []string{
			"/.wine/", "/.local/share/wineprefixes/", "/.local/share/steam/",
			"/.steam/", "/.var/app/", "/.cache/winetricks/", "/.local/share/lutris/",
			"/.local/share/bottles/",
		} {
			if strings.Contains(norm, allowed) {
				// Still flag a hidden component nested inside the allowed prefix.
				after := norm[strings.Index(norm, allowed)+len(allowed):]
				return strings.HasPrefix(after, ".") || strings.Contains(after, "/.")
			}
		}
		return true
	}
	return false
}

func isWineSystemBinary(p string) bool {
	lower := strings.ToLower(p)
	for _, pre := range []string{
		"/usr/lib/wine/", "/usr/lib64/wine/", "/usr/lib/x86_64-linux-gnu/wine/",
		"/usr/lib/i386-linux-gnu/wine/", "/usr/share/wine/", "/opt/wine",
	} {
		if strings.HasPrefix(lower, pre) {
			return true
		}
	}
	return strings.Contains(lower, "/drive_c/windows/system32/") ||
		strings.Contains(lower, "/drive_c/windows/syswow64/")
}
