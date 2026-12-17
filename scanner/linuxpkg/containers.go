package linuxpkg

import (
	"archive/tar"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"errors"
	"io"
	"regexp"
	"strings"

	"github.com/klauspost/compress/zstd"

	"github.com/s-b-repo/cau/internal/lzma"
	"github.com/s-b-repo/cau/internal/safefs"
)

// Defensive caps. A hostile package must degrade to a partial result with a
// warning, never make the scanner allocate without bound, hang, or read out of
// range. These mirror the philosophy of the sibling iso9660 reader.
const (
	maxMembers         = 4096     // directory/archive entries walked
	maxScripts         = 128      // extracted scripts inspected
	maxScriptBytes     = 1 << 20  // 1 MiB per extracted script
	maxDecompressBytes = 64 << 20 // ceiling on any single decompressed stream
	maxManifestBytes   = 4 << 20  // flatpak/appstream manifest text
	maxRPMHeaderStore  = 32 << 20 // RPM header data-store size ceiling
	maxRPMIndexEntries = 1 << 16  // RPM header index-entry ceiling
)

// container is the parsed, format-neutral view the detector scores: which
// package format it is, an optional package name for context, the install-time
// scripts pulled out of it, and the bundle-level signals (flatpak permissions,
// compression we could not open) collected along the way.
type container struct {
	format      Format
	name        string
	scripts     []scriptSource
	findings    []Finding // bundle-level findings (not from script text)
	scriptNames []string  // names of scripts found (for the summary)
	warning     string
}

// ── format sniffing ────────────────────────────────────────────────────────────

// Format identifies the kind of Linux package a buffer is.
type Format string

const (
	FormatUnknown  Format = ""
	FormatDeb      Format = "deb"
	FormatRPM      Format = "rpm"
	FormatArch     Format = "arch"     // .pkg.tar(.zst/.xz/.gz) or a loose tar with pacman metadata
	FormatAPK      Format = "apk"      // Alpine .apk (concatenated gzip tarballs)
	FormatFlatpak  Format = "flatpak"  // single-file bundle or a flatpak-builder manifest
	FormatAppImage Format = "appimage" // type-2 AppImage (ELF + appended squashfs)
	FormatSnap     Format = "snap"     // Snap package (squashfs with snap.yaml + hooks)
	FormatArchive  Format = "archive"  // a generic .zip / .tar wrapper around a payload+script
	FormatDocker   Format = "docker"   // docker/podman save or OCI image tarball
	FormatPKGBUILD Format = "pkgbuild" // a bare PKGBUILD recipe
	FormatScript   Format = "script"   // a bare maintainer/install shell script
	FormatConfig   Format = "config"   // an executable config: .desktop/autostart, systemd unit, shell-rc
)

var (
	magicDeb      = []byte("!<arch>\n")
	magicRPM      = []byte{0xed, 0xab, 0xee, 0xdb}
	magicGzip     = []byte{0x1f, 0x8b}
	magicXz       = []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}
	magicZstd     = []byte{0x28, 0xb5, 0x2f, 0xfd}
	magicBzip2    = []byte("BZh")
	magicELF      = []byte{0x7f, 'E', 'L', 'F'}
	magicAppImage = []byte{0x41, 0x49, 0x02}       // "AI\x02" at offset 8 = AppImage type 2
	magicSquashfs = []byte{0x68, 0x73, 0x71, 0x73} // "hsqs" = SquashFS (snap payload)
)

// Detect reports which package format data is, or FormatUnknown. It is cheap:
// magic-byte and small-prefix checks only. A compressed-tar format needs one
// bounded decompression to be told apart, which detectAndUnwrap returns for
// reuse.
func Detect(data []byte) Format {
	format, _, _ := detectAndUnwrap(data, nil)
	return format
}

// detectAndUnwrap is Detect plus the decompressed body a compressed-tar format
// was decided on. The sniff and the parse then share one bounded decompression
// instead of each paying for their own: compress/bzip2 sizes its Huffman and
// move-to-front tables from the stream's level byte (100 KiB per level), so any
// whole-stream read costs megabytes whether the stream is a package or a KDE
// help index, and a scan meets tens of thousands of those a day.
//
// The body is the decompressed PREFIX (at most sniffDecompressBytes) for a
// gzip/bzip2/xz/zstd stream: when the stream is larger than the sniff bound
// the prefix is still parsed for the format decision and the truncation is
// returned in the warning for the caller to surface — discarding the prefix
// (the old behaviour) made every oversized compressed package invisible. The
// body is nil for a stream that is not a container or decodes to nothing.
func detectAndUnwrap(data []byte, memo *safefs.DecodedPrefix) (Format, []byte, string) {
	switch {
	case bytes.HasPrefix(data, magicDeb) && bytes.Contains(data[:min(len(data), 512)], []byte("debian-binary")):
		return FormatDeb, nil, ""
	case bytes.HasPrefix(data, magicRPM):
		return FormatRPM, nil, ""
	case len(data) >= 11 && bytes.HasPrefix(data, magicELF) && bytes.Equal(data[8:11], magicAppImage):
		return FormatAppImage, nil, ""
	case isSnap(data):
		return FormatSnap, nil, ""
	case isDockerTar(data):
		return FormatDocker, nil, ""
	case bytes.HasPrefix(data, magicBzip2), bytes.HasPrefix(data, magicGzip),
		bytes.HasPrefix(data, magicXz), bytes.HasPrefix(data, magicZstd):
		// One bounded decompression answers every compressed-tar format, and the
		// same bytes are handed to the parser so it does not pay for them again.
		body, warn := decompressPrefix(data, memo)
		if body == nil {
			return FormatUnknown, nil, warn
		}
		if isDockerTar(body) {
			return FormatDocker, body, warn
		}
		if bytes.HasPrefix(data, magicGzip) && isAPKPackage(data, body) {
			return FormatAPK, body, warn
		}
		if tarHasMember(body, isArchMetaName) {
			return FormatArch, body, warn
		}
		if safefs.IsTarHeader(body) {
			return FormatArchive, body, warn
		}
	case isArchPkg(data):
		return FormatArch, nil, ""
	case isFlatpakBundle(data), isFlatpakManifest(data):
		return FormatFlatpak, nil, ""
	case isGenericArchive(data):
		return FormatArchive, nil, ""
	case isPlainTar(data):
		return FormatArchive, nil, ""
	case isPKGBUILD(data):
		return FormatPKGBUILD, nil, ""
	case isShellScript(data):
		return FormatScript, nil, ""
	case isExecConfig(data):
		return FormatConfig, nil, ""
	}
	return FormatUnknown, nil, ""
}

// isArchMetaName names the members an Arch package always carries. A tar with
// one of them is an Arch package however it was compressed.
func isArchMetaName(name string) bool {
	return name == ".INSTALL" || name == ".PKGBUILD" || name == ".PKGINFO" || name == ".MTREE"
}

// parse dispatches to the per-format parser. It never returns nil.
//
// body is the decompressed content the format was sniffed from, when the format
// had one: a compressed tar is handed over whole rather than decompressed a
// second time. It is nil for every other format.
func parse(data []byte, format Format, body []byte) *container {
	switch format {
	case FormatDeb:
		return parseDeb(data)
	case FormatRPM:
		return parseRPM(data)
	case FormatArch:
		return parseArch(data, body)
	case FormatAPK:
		return parseAPK(data)
	case FormatFlatpak:
		return parseFlatpak(data)
	case FormatAppImage:
		return parseAppImage(data)
	case FormatSnap:
		return parseSnap(data)
	case FormatArchive:
		return parseArchive(data, body)
	case FormatDocker:
		return parseDocker(data, body)
	case FormatPKGBUILD:
		return parsePKGBUILD(data)
	case FormatConfig:
		return parseConfig(data)
	case FormatScript:
		return &container{format: FormatScript, scripts: []scriptSource{{name: "script", body: capStr(string(data))}}, scriptNames: []string{"script"}}
	}
	return &container{format: FormatUnknown}
}

// ── .deb (ar archive → control.tar.* → maintainer scripts) ──────────────────────

// debMaintainerScripts are the control-member names the package manager runs,
// in escalation order. Each runs as root around (un)installation.
var debMaintainerScripts = map[string]bool{
	"preinst": true, "postinst": true, "prerm": true, "postrm": true,
	"config": true, "triggers": false, // triggers is data, not a script
}

func parseDeb(data []byte) *container {
	c := &container{format: FormatDeb}
	members, warn := readAr(data)
	if warn != "" {
		c.warning = warn
	}
	for _, m := range members {
		if !strings.HasPrefix(m.name, "control.tar") {
			continue
		}
		body, cerr, truncated := decompressByName(m.name, m.data)
		if cerr != "" {
			c.warning = joinWarn(c.warning, "control member "+cerr)
			c.findings = append(c.findings, Finding{
				Class: "linuxpkg.deb.scripts-not-decoded", Score: 1, Technique: techSupplyChain,
				Detail:   "maintainer scripts are present but could not be decompressed — they were not inspected",
				Evidence: m.name,
			})
			continue
		}
		if truncated {
			// The decompressed prefix is still walked below, but bytes past
			// the cap were never seen: say so in the warning the result
			// carries instead of reading as a complete inspection.
			c.warning = joinWarn(c.warning, "control member decompression truncated at the cap: maintainer scripts past the cap were not inspected")
		}
		c.extractTarScripts([]byte(body), func(name string) (string, bool) {
			base := name[strings.LastIndexByte(name, '/')+1:]
			if script, ok := debMaintainerScripts[base]; ok && script {
				return base, true
			}
			return "", false
		})
	}
	return c
}

// ── Arch (.pkg.tar.* → .INSTALL / .PKGBUILD) ─────────────────────────────────────

// isArchPkg matches a tar — compressed or not — whose members carry Arch's
// metadata. The compressed forms (gzip/bzip2/xz/zstd) are decided in
// detectAndUnwrap, which decompresses a bounded prefix once and hands it to
// the parser as well; this entry point is the loose-tar form, so it reads no
// stream at all.
func isArchPkg(data []byte) bool {
	return tarHasMember(data, isArchMetaName)
}

func parseArch(data []byte, have []byte) *container {
	c := &container{format: FormatArch}
	body, warn := have, ""
	if body == nil {
		body, warn = decompressAny(data)
	}
	if body == nil {
		body = data
	}
	if warn != "" {
		c.warning = warn
	}
	c.extractTarScripts(body, func(name string) (string, bool) {
		switch name {
		case ".INSTALL":
			return ".INSTALL", true
		case ".PKGBUILD", "PKGBUILD":
			return "PKGBUILD", true
		case ".pre-install", ".post-install", ".pre-upgrade", ".post-upgrade", ".pre-deinstall", ".post-deinstall":
			return name, true
		}
		return "", false
	})
	return c
}

// ── Alpine .apk (concatenated gzip tar streams: signature + control + data) ───

func isAPKScriptName(name string) bool {
	switch name {
	case ".pre-install", ".post-install", ".pre-upgrade", ".post-upgrade", ".pre-deinstall", ".post-deinstall":
		return true
	}
	return false
}

func isAPKPackage(raw, firstStream []byte) bool {
	if tarHasMember(firstStream, func(n string) bool {
		return strings.HasPrefix(n, ".SIGN.") || isAPKScriptName(n)
	}) {
		return true
	}
	// Unsigned Alpine .apk starts directly with control tar (.PKGINFO) followed
	// by a second gzip stream for data.
	if tarHasMember(firstStream, func(n string) bool { return n == ".PKGINFO" }) {
		if br := bytes.NewReader(raw); br.Len() > 20 {
			if zr, err := gzip.NewReader(br); err == nil {
				zr.Multistream(false)
				_, cerr := io.Copy(io.Discard, io.LimitReader(zr, sniffDecompressBytes))
				_ = zr.Close()
				rem := br.Len()
				if cerr == nil && rem >= 2 && bytes.HasPrefix(raw[len(raw)-rem:], magicGzip) {
					return true
				}
			}
		}
	}
	return false
}

func parseAPK(data []byte) *container {
	c := &container{format: FormatAPK}
	br := bytes.NewReader(data)
	zr, err := gzip.NewReader(br)
	if err != nil {
		c.warning = "apk gzip: " + err.Error()
		return c
	}
	defer zr.Close()
	// Alpine .apk packages concatenate up to 3 gzip streams:
	// (1) optional signature tar, (2) control tar (.PKGINFO + maintainer scripts), (3) data tar.
	for streamIdx := 0; streamIdx < 3; streamIdx++ {
		zr.Multistream(false)
		streamBytes, trunc, rerr := readAllCappedTrunc(zr, maxDecompressBytes)
		if rerr != nil && len(streamBytes) == 0 {
			break
		}
		if trunc {
			c.warning = joinWarn(c.warning, "apk stream truncated at decompression cap")
		}
		c.extractTarScripts(streamBytes, func(name string) (string, bool) {
			if isAPKScriptName(name) {
				return name, true
			}
			return "", false
		})
		if err := zr.Reset(br); err != nil {
			break
		}
	}
	return c
}

// ── Flatpak (single-file bundle, or a flatpak-builder manifest) ──────────────────

func isFlatpakBundle(data []byte) bool {
	// A .flatpak single-file bundle is an OSTree static-delta wrapped in a GVariant
	// container; it begins with the ASCII tag "flatpak" near the top.
	return bytes.Contains(data[:min(len(data), 256)], []byte("flatpak")) &&
		bytes.Contains(data[:min(len(data), 256)], []byte("xa.metadata"))
}

// looksLikeText rejects binary files (ELF/PE/Mach-O/images/archives) before
// running text-format heuristics or regexes over megabytes of machine code.
func looksLikeText(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	return bytes.IndexByte(data[:min(len(data), 8192)], 0) < 0
}

func isFlatpakManifest(data []byte) bool {
	if !looksLikeText(data) {
		return false
	}
	head := data[:min(len(data), maxManifestBytes)]
	// A flatpak-builder manifest (JSON or YAML) names an app-id and finish-args /
	// modules. Keep the probe specific so ordinary JSON/YAML is not misfiled.
	hasID := bytes.Contains(head, []byte("app-id")) || bytes.Contains(head, []byte("\"id\"")) || bytes.Contains(head, []byte("id:"))
	hasFlatpakKey := bytes.Contains(head, []byte("finish-args")) || bytes.Contains(head, []byte("runtime")) && bytes.Contains(head, []byte("modules"))
	return hasID && hasFlatpakKey
}

// flatpakPerms are finish-args permission grants that widen the sandbox; the
// riskiest ones are a near-full sandbox escape.
var flatpakPerms = []vector{
	{class: "linuxpkg.flatpak.talk-portal-escape", score: 6, technique: techSupplyChain,
		detail: "requests org.freedesktop.Flatpak on the session bus — a full sandbox escape (can spawn host processes)",
		re:     regexp.MustCompile(`(?i)--talk-name=org\.freedesktop\.Flatpak`)},
	{class: "linuxpkg.flatpak.filesystem-host", score: 3, technique: techSupplyChain,
		detail: "grants --filesystem=host (full access to the host filesystem)",
		re:     regexp.MustCompile(`(?i)--filesystem=host\b`)},
	{class: "linuxpkg.flatpak.device-all", score: 2, technique: techSupplyChain,
		detail: "grants --device=all (raw access to every device node)",
		re:     regexp.MustCompile(`(?i)--device=all\b`)},
	{class: "linuxpkg.flatpak.session-bus-all", score: 3, technique: techSupplyChain,
		detail: "grants unrestricted session-bus access (--socket=session-bus with broad talk)",
		re:     regexp.MustCompile(`(?i)--socket=session-bus`)},
}

// flatpakBundleMetaPerms match INI-format permissions inside a single-file
// .flatpak bundle's cleartext `xa.metadata` GVariant header.
var flatpakBundleMetaPerms = []vector{
	{class: "linuxpkg.flatpak.talk-portal-escape", score: 6, technique: techSupplyChain,
		detail: "flatpak bundle requests org.freedesktop.Flatpak on the session bus — a full sandbox escape",
		re:     regexp.MustCompile(`(?im)org\.freedesktop\.Flatpak\s*=\s*(?:talk|own)`)},
	{class: "linuxpkg.flatpak.filesystem-host", score: 3, technique: techSupplyChain,
		detail: "flatpak bundle grants filesystems=host (full host filesystem access)",
		re:     regexp.MustCompile(`(?im)^filesystems=.*\bhost\b`)},
	{class: "linuxpkg.flatpak.device-all", score: 2, technique: techSupplyChain,
		detail: "flatpak bundle grants devices=all (raw access to every device node)",
		re:     regexp.MustCompile(`(?im)^devices=.*\ball\b`)},
	{class: "linuxpkg.flatpak.session-bus-all", score: 3, technique: techSupplyChain,
		detail: "flatpak bundle grants unrestricted session-bus access",
		re:     regexp.MustCompile(`(?im)^sockets=.*\bsession-bus\b`)},
}

func parseFlatpak(data []byte) *container {
	c := &container{format: FormatFlatpak}
	if isFlatpakBundle(data) && !isFlatpakManifest(data) {
		c.findings = append(c.findings, Finding{
			Class: "linuxpkg.flatpak.bundle", Score: 0, Technique: techSupplyChain,
			Detail:   "flatpak single-file bundle detected; its OSTree payload is not unpacked by the pure-Go scanner",
			Evidence: "flatpak bundle",
		})
		// Inspect cleartext xa.metadata permission grants embedded in the bundle header.
		head := string(data[:min(len(data), 1<<20)])
		seen := map[string]bool{}
		for _, p := range append(append([]vector(nil), flatpakPerms...), flatpakBundleMetaPerms...) {
			if seen[p.class] {
				continue
			}
			if loc := p.re.FindStringIndex(head); loc != nil {
				seen[p.class] = true
				c.findings = append(c.findings, Finding{
					Class: p.class, Score: p.score, Technique: p.technique, Detail: p.detail,
					Evidence: excerpt(head, loc[0], loc[1]),
				})
			}
		}
		c.warning = "flatpak bundle payload not unpacked"
		return c
	}
	text := string(data[:min(len(data), maxManifestBytes)])
	for _, p := range flatpakPerms {
		if loc := p.re.FindStringIndex(text); loc != nil {
			c.findings = append(c.findings, Finding{
				Class: p.class, Score: p.score, Technique: p.technique, Detail: p.detail,
				Evidence: excerpt(text, loc[0], loc[1]),
			})
		}
	}
	// build-commands and module sources are shell; run the script heuristic on the
	// whole manifest so an embedded curl|bash in a build step is caught.
	c.scripts = append(c.scripts, scriptSource{name: "flatpak-manifest", body: capStr(text)})
	c.scriptNames = append(c.scriptNames, "flatpak-manifest")
	return c
}

// ── AppImage (type-2: ELF stub + appended squashfs) ──────────────────────────────

// ── Snap (squashfs image with snap.yaml + meta/hooks) ────────────────────────────

func isSnap(data []byte) bool {
	// A .snap is a SquashFS image. Confirm the snap-specific metadata is present
	// so an arbitrary SquashFS filesystem is not misfiled as a snap.
	if !bytes.HasPrefix(data, magicSquashfs) {
		return false
	}
	head := data[:min(len(data), 1<<20)]
	return bytes.Contains(head, []byte("snap.yaml")) || bytes.Contains(head, []byte("meta/hooks")) || bytes.Contains(head, []byte("meta/snap.yaml"))
}

func parseSnap(data []byte) *container {
	c := &container{format: FormatSnap}
	c.findings = append(c.findings, Finding{
		Class: "linuxpkg.snap.package", Score: 0, Technique: techSupplyChain,
		Detail:   "Snap package (SquashFS); its install/configure hooks run on install under confinement set by the snap",
		Evidence: "snap.yaml",
	})
	// Snap hooks (meta/hooks/{install,configure,post-refresh,…}) and snap.yaml
	// `command:` entries live inside the SquashFS, which the pure-Go scanner does
	// not mount. Scan whichever hook/script text is readable in uncompressed
	// regions and note the rest honestly.
	if region := printableShellRegion(data); region != "" {
		c.scripts = append(c.scripts, scriptSource{name: "snap-hook", body: region})
		c.scriptNames = append(c.scriptNames, "snap-hook")
	} else {
		c.warning = "SquashFS payload compressed; hooks not inspected"
	}
	// `classic` confinement removes the sandbox entirely — worth surfacing.
	if bytes.Contains(data[:min(len(data), 1<<20)], []byte("confinement: classic")) {
		c.findings = append(c.findings, Finding{
			Class: "linuxpkg.snap.classic-confinement", Score: 3, Technique: techSupplyChain,
			Detail:   "snap declares classic confinement — it runs with full access to the host, outside the snap sandbox",
			Evidence: "confinement: classic",
		})
	}
	return c
}

func parseAppImage(data []byte) *container {
	c := &container{format: FormatAppImage}
	c.findings = append(c.findings, Finding{
		Class: "linuxpkg.appimage.type2", Score: 0, Technique: techSupplyChain,
		Detail:   "AppImage type-2 (self-mounting ELF with an appended SquashFS) — runs unsandboxed with the user's full privileges",
		Evidence: "AI\\x02",
	})
	// The squashfs payload may be uncompressed or packed (gzip/xz/zstd/lzo). We do
	// not mount it, but AppRun stubs and .desktop lures frequently leave readable
	// shell text in uncompressed regions; scan the whole buffer's printable runs.
	if region := printableShellRegion(data); region != "" {
		c.scripts = append(c.scripts, scriptSource{name: "appimage-embedded", body: region})
		c.scriptNames = append(c.scriptNames, "appimage-embedded")
	} else {
		c.warning = "squashfs payload compressed; embedded scripts not inspected"
	}
	return c
}

// ── bare PKGBUILD / shell maintainer script ──────────────────────────────────────

func isPKGBUILD(data []byte) bool {
	if !looksLikeText(data) {
		return false
	}
	head := data[:min(len(data), 4096)]
	return (bytes.Contains(head, []byte("pkgname=")) || bytes.Contains(head, []byte("# Maintainer"))) &&
		(bytes.Contains(data, []byte("package()")) || bytes.Contains(data, []byte("build()")) || bytes.Contains(data, []byte("source=")))
}

func isShellScript(data []byte) bool {
	if bytes.HasPrefix(data, []byte("#!")) {
		nl := bytes.IndexByte(data, '\n')
		if nl < 0 {
			nl = len(data)
		}
		first := string(data[:nl])
		return strings.Contains(first, "sh") || strings.Contains(first, "bash") || strings.Contains(first, "zsh")
	}
	return false
}

func parsePKGBUILD(data []byte) *container {
	return &container{
		format:      FormatPKGBUILD,
		scripts:     []scriptSource{{name: "PKGBUILD", body: capStr(string(data))}},
		scriptNames: []string{"PKGBUILD"},
	}
}

// ── shared tar/compression helpers ───────────────────────────────────────────────

// extractTarScripts walks a (decompressed) tar stream and, for each member whose
// name pick() accepts, appends the member body as a script. Bounded by maxMembers
// / maxScripts / maxScriptBytes.
func (c *container) extractTarScripts(tarData []byte, pick func(name string) (string, bool)) {
	tr := tar.NewReader(bytes.NewReader(tarData))
	members := 0
	for {
		if members >= maxMembers || len(c.scripts) >= maxScripts {
			c.warning = joinWarn(c.warning, "archive member cap reached")
			return
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return
		}
		if err != nil {
			c.warning = joinWarn(c.warning, "tar: "+err.Error())
			return
		}
		members++
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}
		name := strings.TrimPrefix(hdr.Name, "./")
		label, ok := pick(name)
		if !ok {
			continue
		}
		buf := make([]byte, 0, min64(hdr.Size, maxScriptBytes))
		w := bytes.NewBuffer(buf)
		want := min64(hdr.Size, maxScriptBytes)
		copied, err := io.CopyN(w, tr, want)
		if err != nil && !errors.Is(err, io.EOF) {
			continue
		}
		if errors.Is(err, io.EOF) && copied < want {
			// The tar stream ended inside this member (a truncated prefix
			// cut at a clean EOF boundary): the partial script is not
			// silently dropped, and the gap is visible in the warning.
			c.warning = joinWarn(c.warning, "tar member "+name+" truncated")
			continue
		}
		c.scripts = append(c.scripts, scriptSource{name: label, body: w.String()})
		c.scriptNames = append(c.scriptNames, label)
	}
}

// arMember is one member of an ar archive (the .deb outer container).
type arMember struct {
	name string
	data []byte
}

// readAr parses the ar archive used by .deb. It is tolerant: a truncated member
// stops the walk with a warning rather than erroring.
func readAr(data []byte) ([]arMember, string) {
	if !bytes.HasPrefix(data, magicDeb) {
		return nil, "not an ar archive"
	}
	off := len(magicDeb)
	var out []arMember
	for off+60 <= len(data) {
		if len(out) >= maxMembers {
			return out, "ar member cap reached"
		}
		hdr := data[off : off+60]
		if hdr[58] != 0x60 || hdr[59] != 0x0a {
			return out, "malformed ar header"
		}
		name := strings.TrimRight(string(hdr[0:16]), " ")
		name = strings.TrimSuffix(name, "/") // GNU ar terminates names with '/'
		size := parseDecimal(string(hdr[48:58]))
		off += 60
		if size < 0 || int64(off)+size > int64(len(data)) { // int64: ten digits overflow a 32-bit int
			return out, "truncated ar member"
		}
		out = append(out, arMember{name: name, data: data[off : off+int(size)]})
		off += int(size)
		if size%2 == 1 {
			off++ // members are 2-byte aligned
		}
	}
	return out, ""
}

// sniffDecompressBytes is the prefix a compressed tar is read to. It is
// safefs.Bzip2MaxPrefix, so the gzip and bzip2 paths share one bound and one
// definition of "far enough into a package to tell what it is".
const sniffDecompressBytes = safefs.Bzip2MaxPrefix

// decompressPrefix decodes the first sniffDecompressBytes of a gzip, bzip2,
// xz or zstd stream and returns the prefix. When the stream is larger than
// the sniff bound the prefix is RETURNED (not discarded) together with a
// truncation warning: the old code returned nil, which made every
// oversized compressed package invisible to the format decision. It returns
// (nil, reason) when nothing could be decoded, and (nil, "") for a stream
// that is none of these codecs.
//
// The bzip2 case goes through safefs.ReadBzip2Prefix, which is where the bound
// and its reason are documented: the stdlib reader's tables are sized by the
// stream's level byte and allocated on the first Read, so the cost of reading a
// stream at all is what this bounds, and one read is what a file pays. That
// helper caps at exactly the sniff bound with no probe past it, so a prefix
// that fills the bound is reported as possibly truncated (it may be exact).
//
// xz has no streaming prefix API in internal/lzma, so the stream is decoded
// whole under the decompression cap and then cut to the sniff prefix; a
// stream over the cap reports ErrTooLarge and yields no body.
func decompressPrefix(data []byte, memo *safefs.DecodedPrefix) ([]byte, string) {
	switch {
	case bytes.HasPrefix(data, magicGzip):
		zr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, "gzip: " + err.Error()
		}
		defer zr.Close()
		out, err := io.ReadAll(io.LimitReader(zr, sniffDecompressBytes+1))
		// A truncated or corrupt gzip stream is still a gzip stream: what it
		// managed to decode is what the format decision gets, and a nil (rather
		// than an empty slice) says nothing was decoded at all.
		if err != nil && len(out) == 0 {
			return nil, "gzip stream decoded to nothing"
		}
		warn := ""
		if int64(len(out)) > sniffDecompressBytes {
			out = out[:sniffDecompressBytes]
			warn = "gzip stream is larger than the sniff bound: only the first 4 MiB was inspected"
		} else if err != nil {
			warn = "gzip: " + err.Error()
		}
		return out, warn
	case bytes.HasPrefix(data, magicBzip2):
		// The memo is asked first: compress/bzip2 sizes its Huffman tables from
		// the stream's level byte and allocates them on the first Read, so a
		// stream already decoded by another detector of this file is a second
		// copy of megabytes for no new information.
		var out []byte
		if memo != nil {
			out = memo.Get(data, sniffDecompressBytes)
		}
		if out == nil {
			out = safefs.ReadBzip2Prefix(data)
			if memo != nil {
				memo.Remember(data, out, sniffDecompressBytes)
			}
		}
		if len(out) == 0 {
			return nil, ""
		}
		warn := ""
		if int64(len(out)) >= sniffDecompressBytes {
			out = out[:sniffDecompressBytes]
			warn = "bzip2 stream reaches the sniff bound: only the first 4 MiB was inspected"
		}
		return out, warn
	case bytes.HasPrefix(data, magicXz):
		out, err := lzma.Decode(data, maxDecompressBytes)
		if err != nil {
			if errors.Is(err, lzma.ErrTooLarge) {
				return nil, "xz stream is larger than the decompression bound"
			}
			return nil, "xz: " + err.Error()
		}
		if int64(len(out)) > sniffDecompressBytes {
			return out[:sniffDecompressBytes], "xz stream is larger than the sniff bound: only the first 4 MiB was inspected"
		}
		return out, ""
	case bytes.HasPrefix(data, magicZstd):
		zr, err := zstd.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, "zstd: " + err.Error()
		}
		defer zr.Close()
		out, err := io.ReadAll(io.LimitReader(zr, sniffDecompressBytes+1))
		if err != nil && len(out) == 0 {
			return nil, "zstd stream decoded to nothing"
		}
		warn := ""
		if int64(len(out)) > sniffDecompressBytes {
			out = out[:sniffDecompressBytes]
			warn = "zstd stream is larger than the sniff bound: only the first 4 MiB was inspected"
		} else if err != nil {
			warn = "zstd: " + err.Error()
		}
		return out, warn
	}
	return nil, ""
}

// decompressByName decompresses an archive member by the codec its name implies.
// It returns the decompressed body (possibly a truncated prefix), a failure
// reason when nothing could be decoded (the caller then records an honest
// "not inspected" note instead of a verdict), and whether the body was cut
// short at the decompression cap — including a stream that ends cleanly
// exactly at the cap, where the tar walk sees a clean EOF that hides any
// member the padding pushed past the boundary. xz goes through the in-tree
// internal/lzma decoder and zstd through klauspost/compress, so modern deb
// control members in either codec are inspected rather than skipped.
func decompressByName(name string, data []byte) (string, string, bool) {
	switch {
	case strings.HasSuffix(name, ".tar"):
		b, trunc, _ := readAllCappedTrunc(bytes.NewReader(data), maxDecompressBytes)
		return string(b), "", trunc
	case strings.HasSuffix(name, ".gz"):
		b, trunc, err := gunzipLimit(data, maxDecompressBytes)
		if err != nil && len(b) == 0 {
			return "", "gzip: " + err.Error(), false
		}
		if err != nil {
			trunc = true
		}
		return string(b), "", trunc
	case strings.HasSuffix(name, ".bz2"):
		b, trunc, err := readAllCappedTrunc(bzip2.NewReader(bytes.NewReader(data)), maxDecompressBytes)
		if err != nil && len(b) == 0 {
			return "", "bzip2: " + err.Error(), false
		}
		if err != nil {
			trunc = true
		}
		return string(b), "", trunc
	case strings.HasSuffix(name, ".xz"):
		b, err := lzma.Decode(data, maxDecompressBytes)
		if err != nil {
			return "", "xz: " + err.Error(), false
		}
		return string(b), "", false
	case strings.HasSuffix(name, ".zst"), strings.HasSuffix(name, ".zstd"):
		b, trunc, fail := gunzipZstd(data, maxDecompressBytes)
		return string(b), fail, trunc
	case strings.HasSuffix(name, ".lzma"):
		b, err := lzma.DecodeAlone(data, maxDecompressBytes)
		if err != nil {
			return "", "lzma: " + err.Error(), false
		}
		return string(b), "", false
	}
	b, trunc, _ := readAllCappedTrunc(bytes.NewReader(data), maxDecompressBytes)
	return string(b), "", trunc
}

// decompressAny sniffs the leading magic and decompresses under the single-
// stream cap, returning a warning for any truncation or decode failure the
// caller must surface. It delegates to decompressAnyLimit with
// maxDecompressBytes.
func decompressAny(data []byte) ([]byte, string) {
	return decompressAnyLimit(data, maxDecompressBytes)
}

// decompressAnyLimit is decompressAny under an explicit output limit (the
// docker walk passes its remaining global budget). A truncated result is a
// prefix body plus a warning, never a silent cut.
func decompressAnyLimit(data []byte, limit int64) ([]byte, string) {
	join := func(parts ...string) string {
		out := ""
		for _, p := range parts {
			if p != "" {
				out = joinWarn(out, p)
			}
		}
		return out
	}
	switch {
	case bytes.HasPrefix(data, magicGzip):
		b, trunc, err := gunzipLimit(data, limit)
		if err != nil && len(b) == 0 {
			return nil, "gzip: " + err.Error()
		}
		warn := ""
		if trunc {
			warn = join(warn, "gzip stream truncated at the decompression cap")
		}
		if err != nil {
			warn = join(warn, "gzip: "+err.Error())
		}
		return b, warn
	case bytes.HasPrefix(data, magicBzip2):
		b, trunc, err := readAllCappedTrunc(bzip2.NewReader(bytes.NewReader(data)), limit)
		if err != nil && len(b) == 0 {
			return nil, "bzip2: " + err.Error()
		}
		warn := ""
		if trunc {
			warn = join(warn, "bzip2 stream truncated at the decompression cap")
		}
		if err != nil {
			warn = join(warn, "bzip2: "+err.Error())
		}
		return b, warn
	case bytes.HasPrefix(data, magicXz):
		lim := limit
		if lim > 1<<31-1 {
			lim = 1<<31 - 1
		}
		b, err := lzma.Decode(data, int(lim))
		if err != nil {
			if errors.Is(err, lzma.ErrTooLarge) {
				return nil, "xz stream is larger than the decompression cap"
			}
			return nil, "xz: " + err.Error()
		}
		return b, ""
	case bytes.HasPrefix(data, magicZstd):
		b, trunc, fail := gunzipZstd(data, limit)
		if fail != "" && len(b) == 0 {
			return nil, fail
		}
		warn := fail
		if trunc {
			warn = join(warn, "zstd stream truncated at the decompression cap")
		}
		return b, warn
	}
	return data, "" // assume already a plain tar
}

func gunzip(data []byte) ([]byte, error) {
	b, _, err := gunzipLimit(data, maxDecompressBytes)
	return b, err
}

// gunzipLimit inflates one gzip stream under limit, reporting truncation.
func gunzipLimit(data []byte, limit int64) ([]byte, bool, error) {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, false, err
	}
	defer zr.Close()
	return readAllCappedTrunc(zr, limit)
}

// gunzipZstd inflates one zstd stream under limit. It returns a failure
// reason instead of an error so decompressByName can keep its shape.
func gunzipZstd(data []byte, limit int64) ([]byte, bool, string) {
	zr, err := zstd.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, false, "zstd: " + err.Error()
	}
	defer zr.Close()
	b, trunc, err := readAllCappedTrunc(zr, limit)
	if err != nil && len(b) == 0 {
		return nil, false, "zstd: " + err.Error()
	}
	if err != nil {
		trunc = true
	}
	return b, trunc, ""
}

// readAllCappedTrunc reads r to at most limit bytes and reports whether the
// cap was hit. truncated is set when the stream produced more than limit,
// AND when it ended cleanly with exactly limit bytes: at that boundary the
// old LimitReader(limit) cut gave no signal at all, and a tar prefix cut
// exactly at a member boundary ends in a clean EOF — so a package padded
// exactly to the cap must still warn rather than read as complete. The
// returned body is the first limit bytes.
func readAllCappedTrunc(r io.Reader, limit int64) ([]byte, bool, error) {
	if limit < 0 {
		limit = 0
	}
	out, err := io.ReadAll(io.LimitReader(r, limit+1))
	if int64(len(out)) > limit {
		return out[:limit], true, err
	}
	if int64(len(out)) == limit {
		return out, true, err
	}
	return out, false, err
}

func readAllCapped(r io.Reader) []byte {
	b, _, _ := readAllCappedTrunc(r, maxDecompressBytes)
	return b
}

// tarHasMember reports whether a tar buffer has any member name satisfying
// match. Bounded walk; rejects non-tar inputs before allocating tar.NewReader.
func tarHasMember(data []byte, match func(name string) bool) bool {
	if !safefs.IsTarHeader(data) {
		return false
	}
	tr := tar.NewReader(bytes.NewReader(data))
	for i := 0; i < maxMembers; i++ {
		hdr, err := tr.Next()
		if err != nil {
			return false
		}
		if match(strings.TrimPrefix(hdr.Name, "./")) {
			return true
		}
	}
	return false
}

// printableShellRegion extracts the largest run of printable ASCII that looks
// like shell text from an AppImage ELF region, capped. It is a best-effort read
// of uncompressed stub/AppRun text, never a squashfs mount.
func printableShellRegion(data []byte) string {
	window := data
	if len(window) > maxDecompressBytes {
		window = window[:maxDecompressBytes]
	}
	idx := bytes.Index(window, []byte("#!/"))
	if idx < 0 {
		return ""
	}
	end := idx + maxScriptBytes
	if end > len(window) {
		end = len(window)
	}
	seg := window[idx:end]
	// Trim at the first NUL run (end of a readable string region).
	if z := bytes.IndexByte(seg, 0x00); z > 0 {
		seg = seg[:z]
	}
	return string(seg)
}

// ── small helpers ────────────────────────────────────────────────────────────────

func parseDecimal(s string) int64 {
	s = strings.TrimSpace(s)
	var n int64
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return -1
		}
		n = n*10 + int64(s[i]-'0')
	}
	if s == "" {
		return -1
	}
	return n
}

func capStr(s string) string {
	if len(s) > maxScriptBytes {
		return s[:maxScriptBytes]
	}
	return s
}

func cap64(b []byte) []byte {
	if len(b) > maxDecompressBytes {
		return b[:maxDecompressBytes]
	}
	return b
}

func joinWarn(a, b string) string {
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	return a + "; " + b
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func min64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}
