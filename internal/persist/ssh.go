package persist

import (
	"path/filepath"
	"strings"

	"github.com/s-b-repo/cau/scanner/linuxpkg"
)

// checkSSHConfig audits OpenSSH server and client configuration files plus
// login hook scripts (/etc/ssh/sshd_config, /etc/ssh/sshd_config.d/*,
// /etc/ssh/sshrc, ~/.ssh/rc, /etc/ssh/ssh_config*, ~/.ssh/config).
//
// SSH configuration is a prime persistence and backdoor surface: directives
// like AuthorizedKeysCommand, ForceCommand, Subsystem, ProxyCommand, and sshrc
// execute arbitrary code on connection or authentication, while weakened auth
// or tunneling directives (PermitEmptyPasswords, GatewayPorts, PermitTunnel)
// open covert entry and pivot paths.
func (a *audit) checkSSHConfig(accounts []account) {
	// 1) Server configuration: /etc/ssh/sshd_config and drop-ins.
	sshdFiles := append([]string{"etc/ssh/sshd_config"}, a.list("etc/ssh/sshd_config.d")...)
	for _, rel := range sshdFiles {
		a.auditSSHDConfig(rel, a.read(rel))
	}

	// 2) Global and per-user sshrc login hooks.
	a.scanExec("etc/ssh/sshrc", a.read("etc/ssh/sshrc"), "persist.sshrc", techMOTD, nil)
	for _, u := range accounts {
		rc := filepath.Join(u.home, ".ssh/rc")
		a.scanExec(rc, a.read(rc), "persist.sshrc", techMOTD, nil)
	}

	// 3) Global and per-user SSH client config (ProxyCommand, LocalCommand, forwards).
	clientFiles := append([]string{"etc/ssh/ssh_config"}, a.list("etc/ssh/ssh_config.d")...)
	for _, u := range accounts {
		clientFiles = append(clientFiles, filepath.Join(u.home, ".ssh/config"))
	}
	for _, rel := range clientFiles {
		a.auditSSHClientConfig(rel, a.read(rel))
	}
}

func (a *audit) auditSSHDConfig(rel string, lines []string) {
	for i, line := range lines {
		key, val, ok := parseSSHDirective(line)
		if !ok {
			continue
		}
		lineNum := i + 1
		switch key {
		case "authorizedkeyscommand":
			if strings.EqualFold(val, "none") {
				continue
			}
			a.auditSSHExecDirective(rel, lineNum, val, line, "persist.ssh-config.authorized-keys-command", techSSHKeys,
				"sshd AuthorizedKeysCommand runs an untrusted or hostile program during authentication")
		case "forcecommand":
			fields := strings.Fields(val)
			if len(fields) == 0 || strings.EqualFold(val, "none") || strings.EqualFold(fields[0], "internal-sftp") {
				continue
			}
			a.scanExecLine(rel, lineNum, val, line, "persist.ssh-config.force-command", techSSHKeys)
		case "authorizedkeysfile":
			for _, tok := range strings.Fields(val) {
				if writablePath.MatchString(" " + tok) {
					a.add(Finding{
						Class: "persist.ssh-config.authorized-keys-file", Score: 8, Technique: techSSHKeys,
						Path: rel, Line: lineNum,
						Detail:   "sshd AuthorizedKeysFile trusts keys in a world-writable or hidden location",
						Evidence: line,
					})
					break
				}
			}
		case "subsystem":
			fields := strings.Fields(val)
			if len(fields) < 2 {
				continue
			}
			cmd := strings.Join(fields[1:], " ")
			if strings.EqualFold(fields[1], "internal-sftp") {
				continue
			}
			a.auditSSHExecDirective(rel, lineNum, cmd, line, "persist.ssh-config.subsystem", techSystemd,
				"sshd Subsystem executes a non-system or hostile program on SSH subsystem requests")
		case "permitemptypasswords":
			if strings.EqualFold(val, "yes") {
				a.add(Finding{
					Class: "persist.ssh-config.empty-passwords", Score: 8, Technique: techAuthMod,
					Path: rel, Line: lineNum,
					Detail:   "sshd allows authentication with empty passwords (PermitEmptyPasswords yes)",
					Evidence: line,
				})
			}
		case "gatewayports":
			if strings.EqualFold(val, "yes") || strings.EqualFold(val, "clientspecified") {
				a.add(Finding{
					Class: "persist.ssh-config.gateway-ports", Score: 4, Technique: techSSHTunnel,
					Path: rel, Line: lineNum,
					Detail:   "sshd GatewayPorts permits remote port forwards to bind non-loopback interfaces",
					Evidence: line,
				})
			}
		case "permittunnel":
			if !strings.EqualFold(val, "no") {
				a.add(Finding{
					Class: "persist.ssh-config.permit-tunnel", Score: 4, Technique: techSSHTunnel,
					Path: rel, Line: lineNum,
					Detail:   "sshd PermitTunnel enables tun/tap VPN tunneling over SSH",
					Evidence: line,
				})
			}
		case "permitrootlogin":
			if strings.EqualFold(val, "yes") {
				a.add(Finding{
					Class: "persist.ssh-config.root-login", Score: 3, Technique: techValidAcc,
					Path: rel, Line: lineNum,
					Detail:   "sshd permits direct password root login (PermitRootLogin yes)",
					Evidence: line,
				})
			}
		}
	}
}

func (a *audit) auditSSHClientConfig(rel string, lines []string) {
	for i, line := range lines {
		key, val, ok := parseSSHDirective(line)
		if !ok {
			continue
		}
		lineNum := i + 1
		switch key {
		case "proxycommand", "localcommand":
			if strings.EqualFold(val, "none") {
				continue
			}
			a.scanExecLine(rel, lineNum, val, line, "persist.ssh-client."+key, techUdev)
		case "remoteforward", "dynamicforward":
			a.add(Finding{
				Class: "persist.ssh-client.tunnel-forward", Score: 4, Technique: techSSHTunnel,
				Path: rel, Line: lineNum,
				Detail:   "SSH client configuration defines a persistent reverse or SOCKS tunnel forward",
				Evidence: line,
			})
		}
	}
}

// auditSSHExecDirective checks a server-side SSH command directive
// (AuthorizedKeysCommand, Subsystem). Unlike general scripts, these run
// privileged on every connection, so pointing outside system trees is itself
// high-severity even without a curl|sh pipeline.
func (a *audit) auditSSHExecDirective(rel string, lineNum int, cmd, evidence, class, tech, detail string) {
	if a.scanExecLine(rel, lineNum, cmd, evidence, class, tech) {
		return
	}
	fields := strings.Fields(cmd)
	if len(fields) == 0 {
		return
	}
	bin := strings.Trim(fields[0], `"'`)
	if !inSystemTree(bin) {
		a.add(Finding{
			Class: class, Score: 8, Technique: tech,
			Path: rel, Line: lineNum, Detail: detail, Evidence: evidence,
		})
	}
}

// scanExecLine applies the hostile-command recognisers and writable-path check
// to a single extracted directive value while preserving the file's exact line
// number and original line as evidence.
func (a *audit) scanExecLine(rel string, lineNum int, text, evidence, family, tech string) bool {
	hit := false
	for _, f := range linuxpkg.ScanText("persist", text) {
		if execVectors[f.Class] {
			a.add(Finding{
				Class: family + "." + strings.TrimPrefix(f.Class, "linuxpkg.script."),
				Score: 9, Technique: tech, Path: rel, Line: lineNum,
				Detail: f.Detail, Evidence: evidence,
			})
			hit = true
		}
	}
	if !hit && writablePath.MatchString(text) {
		a.add(Finding{
			Class: family + ".writable-path", Score: 8, Technique: tech,
			Path: rel, Line: lineNum,
			Detail:   "an autostart or SSH directive executes from a world-writable or hidden location",
			Evidence: evidence,
		})
		hit = true
	}
	return hit
}

// parseSSHDirective splits an OpenSSH config line into lowercase keyword and
// trimmed argument, handling both whitespace and '=' separators.
func parseSSHDirective(line string) (key, val string, ok bool) {
	t := strings.TrimSpace(line)
	if t == "" || strings.HasPrefix(t, "#") {
		return "", "", false
	}
	idx := strings.IndexAny(t, " \t=")
	if idx <= 0 {
		return "", "", false
	}
	key = strings.ToLower(strings.TrimSpace(t[:idx]))
	val = strings.TrimSpace(strings.TrimLeft(t[idx:], " \t="))
	if key == "" || val == "" {
		return "", "", false
	}
	return key, val, true
}
