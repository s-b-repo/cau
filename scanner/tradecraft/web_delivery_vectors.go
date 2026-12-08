package tradecraft

// Web, email, and initial-access delivery detectors:
//
//   - HTML Smuggling: in-browser Blob + URL.createObjectURL / msSaveOrOpenBlob
//     assembling a decoded executable/archive/ISO/LNK download to bypass gateways.
//   - ClickFix / Fake-CAPTCHA clipboard-to-shell lures: web pages copying
//     PowerShell/mshta/cmd/curl-pipe-sh commands into the clipboard.
//   - SVG script/smuggling droppers: <svg carrying <script/onload + obfuscated
//     execution or Blob/data-URI payload assembly.
//   - HTA / COM Scriptlet (.sct/.wsf) droppers: <HTA:APPLICATION or <scriptlet>
//     paired with ActiveXObject / WScript.Shell / PowerShell / ADODB.Stream.
//   - Email (.eml) MIME smuggling: double-extension lures or base64-encoded
//     executable/ISO/LNK/HTA attachments.

const (
	classHTMLSmuggling = "tradecraft.web.html-smuggling"
	classClickFix      = "tradecraft.web.clickfix-clipboard-lure"
	classSVGDropper    = "tradecraft.web.svg-script-dropper"
	classHTAScriptlet  = "tradecraft.web.hta-or-scriptlet"
	classEmailSmuggle  = "tradecraft.email.attachment-smuggling"
)

func init() {
	catalog[classHTMLSmuggling] = catalogEntry{8, "T1027.009", "HTML smuggling: browser script decodes an embedded payload into a Blob and triggers a file download"}
	catalog[classClickFix] = catalogEntry{8, "T1204.002", "ClickFix social-engineering lure copies a shell/PowerShell/mshta command to the user's clipboard"}
	catalog[classSVGDropper] = catalogEntry{8, "T1027.009", "SVG image embeds active script logic (eval/atob/Blob/redirect) used as a smuggling or phishing dropper"}
	catalog[classHTAScriptlet] = catalogEntry{8, "T1218", "HTA application or COM scriptlet (.sct/.wsf) invokes WScript.Shell, ActiveXObject, PowerShell, or ADODB.Stream"}
	catalog[classEmailSmuggle] = catalogEntry{8, "T1204.002", "MIME email carries a double-extension lure or base64-encoded executable/ISO/LNK/HTA attachment"}

	vectors = append(vectors, webDeliveryVectors...)
}

var webDeliveryVectors = []vector{
	// ── HTML Smuggling ──
	v(classHTMLSmuggling, "createobjecturl", `\bURL\.createObjectURL\s*\(`,
		`(?:\batob\s*\(|\bUint8Array\b|\bfromCharCode\b)`,
		`(?:\.download\s*=\s*['"][^'"]+\.(?:exe|dll|iso|img|lnk|msi|zip|cab|hta|vbs|ps1|bat|scr|dmg|pkg)['"]|octet-stream)`).within(sameUnit),
	v(classHTMLSmuggling, "mssaveoropenblob", `\bmsSaveOrOpenBlob\s*\(`,
		`(?:\batob\s*\(|\bUint8Array\b|\bfromCharCode\b)`).within(sameUnit),

	// ── ClickFix / Fake CAPTCHA clipboard-to-shell social engineering ──
	v(classClickFix, "writetext", `navigator\.clipboard\.writeText\s*\(`,
		`(?:\bpowershell(?:\.exe)?\b|\bmshta(?:\.exe)?\b|\bcmd(?:\.exe)?\s+/c\b|\bcurl\b[^\n]{0,100}\|\s*(?:ba|z)?sh\b|\biwr\b[^\n]{0,100}\|\s*iex\b)`).within(sameUnit),
	v(classClickFix, "execcommand", `document\.execCommand\s*\(\s*['"]copy['"]\s*\)`,
		`(?:\bpowershell(?:\.exe)?\b|\bmshta(?:\.exe)?\b|\bcmd(?:\.exe)?\s+/c\b|Win\s*\+\s*R|Windows\s*\+\s*R)`).within(sameUnit),

	// ── SVG script / smuggling droppers ──
	v(classSVGDropper, "<svg", `<svg\b`,
		`(?:<script\b|\bonload\s*=)`,
		`(?:\batob\s*\(|\beval\s*\(|\bFunction\s*\(|\bcreateObjectURL\b|window\.location|document\.write\s*\(|data:application/)`).within(sameUnit),

	// ── HTA / COM Scriptlet (.sct / .wsf) ──
	v(classHTAScriptlet, "hta:application", `<hta:application\b`,
		`(?:\bWScript\.Shell\b|\bShell\.Application\b|\bActiveXObject\b|\bADODB\.Stream\b|\bMSXML2\.XMLHTTP\b|\bpowershell(?:\.exe)?\b|\bCreateObject\s*\()`).within(sameUnit),
	v(classHTAScriptlet, "<scriptlet", `<scriptlet\b`,
		`(?:\bWScript\.Shell\b|\bActiveXObject\b|\bCreateObject\s*\(|\bGetObject\s*\()`).within(sameUnit),
	v(classHTAScriptlet, "<registration", `<registration\b[^\n]{0,120}\bprogid\s*=`,
		`(?:\bWScript\.Shell\b|\bActiveXObject\b|\bCreateObject\s*\(|\bRun\s*\()`).within(sameUnit),

	// ── Email (.eml) MIME attachment smuggling ──
	v(classEmailSmuggle, "content-disposition", `Content-Disposition:\s*attachment\s*;[^\n]{0,160}filename\*?=\s*["']?[^\n"']+\.(?:pdf|docx?|xlsx?|pptx?|jpg|png|txt)\.(?:exe|scr|bat|cmd|vbs|vbe|js|jse|hta|lnk|iso|msi|ps1)["']?`),
	v(classEmailSmuggle, "content-transfer-encoding", `Content-Transfer-Encoding:\s*base64\b`,
		`Content-Disposition:\s*attachment\s*;[^\n]{0,160}filename\*?=\s*["']?[^\n"']+\.(?:exe|dll|scr|hta|lnk|iso|img|vbs|vbe|jse|ps1|bat|cmd|msi)["']?`).within(sameUnit),
}
