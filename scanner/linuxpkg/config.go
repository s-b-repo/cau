package linuxpkg

import (
	"bytes"
	"regexp"
	"strings"
	"unsafe"
)

// This file extends the detector to executable *configuration*: the files a
// desktop session, service manager or shell runs on login/boot without the user
// re-confirming anything. These are a favourite persistence and
// initial-foothold surface on Linux:
//
//   - XDG autostart / .desktop entries (~/.config/autostart, /etc/xdg/autostart,
//     and KDE's own service and applet .desktop files) — Exec= runs at login.
//   - systemd unit files (.service/.timer) — ExecStart= runs at boot / on a timer.
//   - shell startup files ("bash setup": .bashrc/.bash_profile/.profile/.zshrc,
//     /etc/profile.d, /etc/bash.bashrc) and KDE's autostart-scripts / env .sh —
//     sourced on every login shell.
//
// The same install-script vectors (vectors.go) apply to the command these
// configs launch; on top of them we add config-shaped tells: an autostart/unit
// whose Exec target lives in a world-writable or hidden location. Detection is
// content-based and conservative — a benign .bashrc or a normal .desktop launcher
// scores zero.

const (
	techXDGAutostart = "T1547.013" // Boot or Logon Autostart Execution: XDG Autostart Entries
)

// configVectors are the config-shaped tells, scored on top of the shared script
// vectors that also run over every extracted Exec/ExecStart command.
var configVectors = []vector{
	{
		class: "linuxpkg.config.autostart-world-writable-exec", score: 6, technique: techXDGAutostart,
		detail: "an autostart/unit launches a program from a world-writable path (/tmp, /dev/shm, /var/tmp)",
		re:     regexp.MustCompile(`(?im)^\s*(?:Exec|ExecStart)\s*=\s*\S*(?:/tmp/|/dev/shm/|/var/tmp/)`),
	},
	{
		class: "linuxpkg.config.autostart-hidden-exec", score: 5, technique: techXDGAutostart,
		detail: "an autostart/unit launches a hidden program (a dotfile or dot-directory target)",
		re:     regexp.MustCompile(`(?im)^\s*(?:Exec|ExecStart)\s*=\s*\S*/\.[A-Za-z0-9._-]+/`),
	},
	{
		class: "linuxpkg.config.autostart-inline-shell", score: 6, technique: techXDGAutostart,
		detail: "an autostart/unit Exec line is an inline shell one-liner (sh -c …) rather than a program",
		re:     regexp.MustCompile(`(?im)^\s*(?:Exec|ExecStart)\s*=\s*\S*(?:ba|z)?sh\s+-c\b`),
	},
}

// aptSourceVectors flag abuse in APT / nala repository sources (sources.list,
// sources.list.d/*.list and the deb822 *.sources format). An attacker who adds a
// repository — or weakens an existing one — gets code execution via the next
// `apt upgrade`, so these are supply-chain tells.
var aptSourceVectors = []vector{
	{
		class: "linuxpkg.apt.trusted-yes", score: 6, technique: techSupplyChain,
		detail: "an APT source sets [trusted=yes] / Trusted: yes, disabling package signature verification",
		re:     regexp.MustCompile(`(?i)(?:\[[^\]]*\btrusted=yes\b[^\]]*\]|^\s*Trusted:\s*yes)`),
	},
	{
		class: "linuxpkg.apt.ip-literal-repo", score: 5, technique: techSupplyChain,
		detail: "an APT source points at a bare IP-literal host rather than a named repository",
		re:     regexp.MustCompile(`(?im)^\s*(?:deb(?:-src)?\b.*|URIs:\s*)https?://(?:\d{1,3}\.){3}\d{1,3}\b`),
	},
	{
		class: "linuxpkg.apt.insecure-http", score: 2, technique: techSupplyChain,
		detail: "an APT source fetches packages over plain http:// (no transport integrity)",
		re:     regexp.MustCompile(`(?im)^\s*(?:deb(?:-src)?\s+(?:\[[^\]]*\]\s*)?|URIs:\s*)http://`),
	},
	{
		class: "linuxpkg.apt.pipe-in-signed-by", score: 6, technique: techSupplyChain,
		detail: "an APT source embeds a command substitution / pipe in a key or option field",
		re:     regexp.MustCompile(`(?im)^\s*(?:deb(?:-src)?\b|Signed-By:).*(?:\$\(|` + "`" + `|\|\s*(?:ba)?sh\b)`),
	},
}

// repoConfigVectors flag weakened package-manager repository configurations
// across DNF/YUM (.repo), Pacman (pacman.conf), and Alpine APK (repositories).
var repoConfigVectors = []vector{
	{
		class: "linuxpkg.repo.gpgcheck-disabled", score: 6, technique: techSupplyChain,
		detail: "a DNF/YUM repository config disables GPG signature verification (gpgcheck=0 / repo_gpgcheck=0)",
		re:     regexp.MustCompile(`(?im)^\s*(?:repo_)?gpgcheck\s*=\s*(?:0|false|no)\b`),
	},
	{
		class: "linuxpkg.repo.pacman-siglevel-disabled", score: 6, technique: techSupplyChain,
		detail: "a pacman configuration disables package signature verification (SigLevel = Never / TrustAll)",
		re:     regexp.MustCompile(`(?im)^\s*SigLevel\s*=\s*.*\b(?:Never|TrustAll)\b`),
	},
	{
		class: "linuxpkg.repo.ip-literal-repo", score: 5, technique: techSupplyChain,
		detail: "a package repository points at a bare IP-literal host rather than a named repository",
		re:     regexp.MustCompile(`(?im)^\s*(?:baseurl|mirrorlist|Server)\s*=\s*https?://(?:\d{1,3}\.){3}\d{1,3}\b`),
	},
	{
		class: "linuxpkg.repo.insecure-http", score: 2, technique: techSupplyChain,
		detail: "a package repository fetches packages over plain http:// (no transport integrity)",
		re:     regexp.MustCompile(`(?im)^\s*(?:baseurl|Server)\s*=\s*http://`),
	},
}

func isRepoConfig(head []byte) bool {
	if !looksLikeText(head) {
		return false
	}
	if (bytes.Contains(head, []byte("baseurl=")) || bytes.Contains(head, []byte("baseurl =")) || bytes.Contains(head, []byte("mirrorlist="))) &&
		(bytes.Contains(head, []byte("gpgcheck")) || bytes.Contains(head, []byte("enabled=")) || bytes.Contains(head, []byte("enabled ="))) {
		return true
	}
	if bytes.Contains(head, []byte("SigLevel")) && (bytes.Contains(head, []byte("Server")) || bytes.Contains(head, []byte("[options]"))) {
		return true
	}
	return false
}

func isAptSources(data []byte) bool {
	head := data[:min(len(data), maxManifestBytes)]
	if hasDebLine(head) {
		return true
	}
	return bytes.Contains(head, []byte("Types:")) && bytes.Contains(head, []byte("URIs:"))
}

var (
	reDebLine     = regexp.MustCompile(`^deb(?:-src)?\s+(?:\[[^\]]*\]\s*)?[a-z]+://`)
	reExecLine    = regexp.MustCompile(`(?im)^\s*(?:Exec|ExecStart|ExecStartPre|ExecStartPost|TryExec)\s*=\s*(.+)$`)
	reShellRCMark = regexp.MustCompile(`^(?:export\s+\w+=|alias\s+\w+=|PATH=|source\s+|\.\s+[~/]|eval\s+")`)
)

func isHorizSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\f'
}

// onlySpaceSinceNL reports whether every byte on the line before pos is
// horizontal whitespace (so `(?m)^\s*` can reach pos).
func onlySpaceSinceNL(b []byte, pos int) bool {
	for i := pos - 1; i >= 0; i-- {
		if b[i] == '\n' {
			return true
		}
		if !isHorizSpace(b[i]) {
			return false
		}
	}
	return true
}

func hasDesktopEntry(head []byte) bool {
	if !bytes.Contains(head, []byte("[Desktop ")) {
		return false
	}
	for off := 0; off < len(head); {
		idx := bytes.Index(head[off:], []byte("[Desktop "))
		if idx < 0 {
			return false
		}
		pos := off + idx
		if pos == 0 || head[pos-1] == '\n' {
			rest := head[pos:]
			if bytes.HasPrefix(rest, []byte("[Desktop Entry]")) {
				return true
			}
			if bytes.HasPrefix(rest, []byte("[Desktop Action")) {
				return bytes.IndexByte(rest, ']') >= 0
			}
		}
		off = pos + 1
	}
	return false
}

func hasSystemdUnit(head []byte) bool {
	for _, hdr := range [][]byte{[]byte("[Unit]"), []byte("[Service]"), []byte("[Timer]")} {
		for off := 0; off < len(head); {
			idx := bytes.Index(head[off:], hdr)
			if idx < 0 {
				break
			}
			pos := off + idx
			if pos == 0 || head[pos-1] == '\n' {
				return true
			}
			off = pos + 1
		}
	}
	return false
}

// hasDebLine checks reDebLine without running an NFA across megabytes of
// binary data: it uses SIMD bytes.Index to visit only line-leading `deb ` /
// `deb-src ` candidates when `://` is also present.
func hasDebLine(head []byte) bool {
	if !bytes.Contains(head, []byte("://")) {
		return false
	}
	for off := 0; off < len(head); {
		idx := bytes.Index(head[off:], []byte("deb"))
		if idx < 0 {
			return false
		}
		pos := off + idx
		if onlySpaceSinceNL(head, pos) && reDebLine.Match(head[pos:min(len(head), pos+4096)]) {
			return true
		}
		off = pos + 3
	}
	return false
}

func hasShellRCMark(head []byte) bool {
	// Fast SIMD search for each case-sensitive keyword at line start.
	for _, kw := range [][]byte{[]byte("export"), []byte("alias"), []byte("PATH="), []byte("source"), []byte("eval"), []byte(".")} {
		for off := 0; off < len(head); {
			idx := bytes.Index(head[off:], kw)
			if idx < 0 {
				break
			}
			pos := off + idx
			if onlySpaceSinceNL(head, pos) && reShellRCMark.Match(head[pos:]) {
				return true
			}
			off = pos + len(kw)
		}
	}
	return false
}

type configKind uint8

const (
	configNone configKind = iota
	configUnit
	configAptSources
	configRepoConfig
	configShellRC
)

func classifyExecConfig(data []byte) configKind {
	// Executable binaries can carry shell scripts. Check their line starts
	// with byte searches so ordinary machine code stays cheap to classify.
	head := data[:min(len(data), maxManifestBytes)]
	if hasDesktopEntry(head) || hasSystemdUnit(head) {
		return configUnit
	}
	if isAptSources(head) {
		return configAptSources
	}
	if isRepoConfig(head) {
		return configRepoConfig
	}
	// A shebang means the file is a script, which FormatScript already claims.
	if !bytes.HasPrefix(data, []byte("#!")) && hasShellRCMark(head) {
		return configShellRC
	}
	return configNone
}

// isExecConfig reports whether data is an executable configuration file we scan.
// It is deliberately specific: a structured desktop/systemd unit, or a shell
// startup file that actually carries shell directives.
func isExecConfig(data []byte) bool {
	return classifyExecConfig(data) != configNone
}

func parseConfig(data []byte) *container {
	c := &container{format: FormatConfig}
	head := data[:min(len(data), maxManifestBytes)]
	text := unsafe.String(unsafe.SliceData(head), len(head)) // audit:ok read-only view over immutable scan buffer; findings clone/truncate excerpts

	switch classifyExecConfig(data) {
	case configAptSources:
		// APT / nala repository sources.
		seen := make(map[string]bool)
		for _, v := range aptSourceVectors {
			if loc := v.re.FindStringIndex(text); loc != nil && !seen[v.class] {
				seen[v.class] = true
				c.findings = append(c.findings, Finding{
					Class: v.class, Score: v.score, Technique: v.technique, Detail: v.detail,
					Evidence: strings.Clone(excerpt(text, loc[0], loc[1])),
				})
			}
		}
		c.scriptNames = append(c.scriptNames, "apt-sources")
		return c

	case configRepoConfig:
		seen := make(map[string]bool)
		for _, v := range repoConfigVectors {
			if loc := v.re.FindStringIndex(text); loc != nil && !seen[v.class] {
				seen[v.class] = true
				c.findings = append(c.findings, Finding{
					Class: v.class, Score: v.score, Technique: v.technique, Detail: v.detail,
					Evidence: strings.Clone(excerpt(text, loc[0], loc[1])),
				})
			}
		}
		c.scriptNames = append(c.scriptNames, "repo-config")
		return c

	case configUnit:
		// Config-shaped tells over the raw unit text.
		seen := make(map[string]bool)
		for _, v := range configVectors {
			if loc := v.re.FindStringIndex(text); loc != nil && !seen[v.class] {
				seen[v.class] = true
				c.findings = append(c.findings, Finding{
					Class: v.class, Score: v.score, Technique: v.technique, Detail: v.detail,
					Evidence: strings.Clone(excerpt(text, loc[0], loc[1])),
				})
			}
		}
		// Extract each Exec/ExecStart command so the shared script vectors see the
		// actual launched command line.
		for _, m := range reExecLine.FindAllStringSubmatch(text, 64) {
			cmd := strings.TrimSpace(m[1])
			cmd = strings.TrimPrefix(cmd, "/usr/bin/env ")
			c.scripts = append(c.scripts, scriptSource{name: "Exec", body: strings.Clone(capStr(cmd))})
		}
		c.scriptNames = append(c.scriptNames, "unit")
		return c
	}

	// Shell startup file ("bash setup" / KDE autostart-scripts): scan the whole
	// body with the script vectors.
	c.scripts = append(c.scripts, scriptSource{name: "shell-rc", body: capStr(text)})
	c.scriptNames = append(c.scriptNames, "shell-rc")
	return c
}
