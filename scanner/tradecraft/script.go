package tradecraft

import (
	"regexp"
	"strings"
	"sync"

	"github.com/s-b-repo/cau/internal/prefilter"
)

// maxScriptBytes bounds the regular-expression pass. Larger text is not a
// script anyone wrote; it is data, and it still reaches the carrier decoders.
const maxScriptBytes = 4 << 20

// vector is one behaviour. Every pattern in all must match, so a vector can
// require a source and a sink. hint is a lower-case literal the text must
// contain, which keeps the common case to one substring search.
type vector struct {
	class string
	hint  string
	// guard, when set, is a cheap pre-check that must hold before any regex
	// runs, for patterns whose structure has no fixed multi-byte literal.
	guard func(string) bool
	all   []*lazyRegexp
	// except excuses a match of the first expression when the line holding it
	// matches, for the rare benign shape that is otherwise the attack exactly.
	except *lazyRegexp
	// span is how far apart the expressions may match; see within. Zero means
	// anywhere in the file.
	span int
	// min is how many times the first expression has to match; see atLeast.
	min int
}

func (vec vector) withGuard(fn func(string) bool) vector {
	vec.guard = fn
	return vec
}

// within requires every expression to match inside one window reaching n bytes
// either side of a match of the first, which is the anchor.
//
// Without it the expressions may match anywhere in a file of up to
// maxScriptBytes, and that is right for a twenty-line script and wrong for a
// library: a module that opens a socket in one function, starts a subprocess in
// a second and names /bin/sh in a comment is not a shell wired to a socket.
// Measured on 48,390 scripts of a Kali install, the unbounded form of the
// network-shell vectors convicted Python's own test support module, yt-dlp and
// the speech dispatcher's configuration tool. The behaviour itself fits in a
// dozen lines wherever it is real, and the window lost no detection in the lab
// corpus's dev split or its reverse-shell splits.
func (vec vector) within(n int) vector {
	vec.span = n
	return vec
}

// atLeast requires the first expression to match n times. It is for an idiom
// that is ordinary once and a technique in bulk: one reordered format string
// is localisation, a file of them is an obfuscator's output.
func (vec vector) atLeast(n int) vector {
	vec.min = n
	return vec
}

// trustedInstaller names exact bootstrap URLs that are download-and-execute by
// design: Chocolatey's own install line is in thousands of admin scripts (measured:
// 15 of 5,701 public ones). Exact paths on hosts an attacker cannot publish at, so
// a package hosted on the same site is not excused.
const trustedInstaller = `https://(?:community\.)?chocolatey\.org/install\.ps1\b|https://get\.scoop\.sh\b|https://dot\.net/v1/dotnet-install\.ps1\b|https://aka\.ms/\S`

// unless adds an exception to a vector.
func (vec vector) unless(pattern string) vector {
	vec.except = lazy(`(?i)` + pattern)
	return vec
}

// maxAnchors bounds how many matches of a vector's first expression are tried.
// A file with more than this many is not waiting on the last one to be judged.
const maxAnchors = 64

// anchors returns the matches of re that the exception does not excuse, up to
// limit of them. A file naming a trusted installer on one line and a stranger's
// URL on the next must still fire, so every match is considered, not only the
// first.
func anchors(re, except *lazyRegexp, text string, limit int) [][]int {
	if except == nil {
		if limit == 1 {
			if loc := re.FindStringIndex(text); loc != nil {
				return [][]int{loc}
			}
			return nil
		}
		return re.re().FindAllStringIndex(text, limit)
	}
	var out [][]int
	for _, loc := range re.re().FindAllStringIndex(text, maxAnchors) {
		start := strings.LastIndexByte(text[:loc[0]], '\n') + 1
		end := len(text)
		if i := strings.IndexByte(text[loc[1]:], '\n'); i >= 0 {
			end = loc[1] + i
		}
		if !except.re().MatchString(text[start:end]) {
			if out = append(out, loc); len(out) == limit {
				break
			}
		}
	}
	return out
}

// firstMatch finds the first match of re that the exception does not excuse.
func firstMatch(re, except *lazyRegexp, text string) []int {
	if locs := anchors(re, except, text, 1); len(locs) > 0 {
		return locs[0]
	}
	return nil
}

// match reports whether vec describes text, and the evidence to show for it:
// the text its first expression matched.
func (vec vector) match(text string) (evidence string, ok bool) {
	return vec.matchWithHits(text, prefilter.Hits{}, 0)
}

// matchWithHits is match narrowed by prefilter byte spans when available.
func (vec vector) matchWithHits(text string, hits prefilter.Hits, startIdx int) (evidence string, ok bool) {
	lo, hi, spanOK := hits.Span(startIdx, text)
	if !spanOK {
		return "", false
	}
	sub := text[lo:hi]
	first, rest := vec.all[0], vec.all[1:]
	if vec.min > 1 && len(first.re().FindAllStringIndex(sub, vec.min)) < vec.min {
		return "", false
	}
	if vec.span == 0 {
		loc := firstMatch(first, vec.except, sub)
		if loc == nil {
			return "", false
		}
		for j, re := range rest {
			rlo, rhi, rok := hits.Span(startIdx+1+j, text)
			if !rok || !re.MatchString(text[rlo:rhi]) {
				return "", false
			}
		}
		return trunc(sub[loc[0]:loc[1]], 120), true
	}
next:
	for _, loc := range anchors(first, vec.except, sub, maxAnchors) {
		a0, a1 := lo+loc[0], lo+loc[1]
		window := text[max(0, a0-vec.span):min(len(text), a1+vec.span)]
		for _, re := range rest {
			if !re.MatchString(window) {
				continue next
			}
		}
		return trunc(text[a0:a1], 120), true
	}
	return "", false
}

// lazyRegexp compiles the first time it is run. Compiling this table was nearly all
// of the program's start-up, paid by every command including `cau version`, and the
// filter means most expressions never run on most files, so most of that work and
// memory was for nothing. TestEveryExpressionCompiles is what catches a bad pattern,
// where a package-level MustCompile used to.
type lazyRegexp struct {
	expr string
	re   func() *regexp.Regexp
}

func lazy(expr string) *lazyRegexp {
	return &lazyRegexp{expr, sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(expr) })}
}

func (l *lazyRegexp) String() string { return l.expr }

// FindStringIndex is regexp.Regexp's, compiling on first use.
func (l *lazyRegexp) FindStringIndex(s string) []int { return l.re().FindStringIndex(s) }

// MatchString is regexp.Regexp's, compiling on first use.
func (l *lazyRegexp) MatchString(s string) bool { return l.re().MatchString(s) }

func rx(p string) *regexp.Regexp { return regexp.MustCompile(`(?i)` + p) }

func v(class, hint string, patterns ...string) vector {
	re := make([]*lazyRegexp, len(patterns))
	for i, p := range patterns {
		re[i] = lazy(`(?i)` + p)
	}
	return vector{class: class, hint: hint, all: re}
}

// How far apart the parts of one behaviour may sit; see vector.within. nearby is
// the same few lines, which is where a one-liner or a short function keeps
// everything. sameUnit is the same short script: the longest real shape in the
// lab corpus names its shell in a configuration block and wires the socket a
// hundred lines further down.
const (
	nearby   = 600
	sameUnit = 4096
)

// Shared fragments.
const (
	// reqSuper is PHP's request input. $_SERVER is only partly that: its HTTP_*
	// entries, the query string and the path belong to the client, while argv,
	// HOME and DOCUMENT_ROOT belong to the machine, and every console script
	// reads those. Counting all of $_SERVER as the request convicted Symfony's
	// Process component and its PHPUnit bridge for running their own commands.
	reqSuper = `(?:\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|\$_SERVER\s*\[\s*["']?(?:HTTP_\w+|QUERY_STRING|REQUEST_URI|PATH_INFO|PHP_SELF|PHP_AUTH_\w+|REMOTE_(?:ADDR|PORT|HOST))\b)`
	// dlCall is a PowerShell download. The two aliases only count with an
	// argument after them: a syntax highlighter's keyword list names iwr and
	// irm next to iex and downloads nothing.
	dlCall    = `DownloadString|DownloadData|Invoke-WebRequest|Invoke-RestMethod|\b(?:iwr|irm)\s+(?:-\w+\s+)*["'(]?(?:https?:|\$|\()`
	phpSink   = `(?:^|[^>\w:$])(?:system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec|assert|eval)\s*\(`
	shellPath = `/bin/(?:ba|z|da)?sh\b|cmd\.exe|powershell\.exe`
	// socat's EXEC runs anything; only a shell makes it a network shell.
	socatShell = `['"]?(?:/\S*/)?(?:(?:ba|z|da)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?)\b`
)

var vectors = []vector{
	// ── Web shells ──
	v(classPHPRequestExec, "$_", phpSink+`\s*(?:[a-z_0-9]+\s*\(\s*)*`+reqSuper),
	// The same shape with the request value concatenated into the command
	// rather than passed whole: `system("./x " . $_SERVER['REMOTE_ADDR'])`.
	// The gap is bounded and cannot cross a parenthesis or a statement
	// boundary, so it stays the one sink and the one request in the same
	// expression.
	v(classPHPRequestExec, "$_", phpSink+`\s*[^;()\n]{0,80}`+reqSuper),
	// Backticks run commands in PHP, but they are also the markup of every
	// docblock, so one only counts where an expression can start.
	v(classPHPRequestExec, "$_", "(?:<\\?=|<\\?php\\s|=\\s*|\\(\\s*|\\becho\\s+|\\bprint\\s+|\\breturn\\s+)`[^`\n]{0,120}\\$_(?:GET|POST|REQUEST|COOKIE)\\b"),
	v(classPHPEvalDecode, "eval", `\b(?:eval|assert)\s*\(\s*(?:gzinflate|gzuncompress|gzdecode|str_rot13|base64_decode|rawurldecode|hex2bin|strrev)\s*\(`),
	v(classASPExec, "wscript.shell", `WScript\.Shell`, `\.(?:Exec|Run)\s*\(`, `\bRequest(?:\.Form|\.QueryString)?\s*[(.]`),
	v(classASPXExec, "<%@", `<%@\s*(?:Page|Control|WebHandler)`, `\bProcess(?:StartInfo|\.Start)\b`, `\bRequest[.\[]|\.Text\b`),
	v(classJSPExec, "getparameter", `<%`, `Runtime\.getRuntime\(\)\.exec|\bProcessBuilder\b`, `request\.getParameter`),
	v(classCFMExec, "cfexecute", `<cfexecute\b`, `#\s*(?:form|url)\.|<cfform|<form`),
	// A CGI script writes its own header, so the header has to be printed: a
	// PowerShell test with a param() block and a Content-Type string is not one.
	v(classCGIExec, "content", `\b(?:print|printf|echo|puts)\b[^\n]{0,24}Content-type:`, `\$ENV\{\s*['"]?QUERY_STRING|\bparam\s*\(|cgi\.FieldStorage`,
		"`[^`\n]*\\$\\w+[^`\n]*`|\\bsystem\\s*\\(|\\bexec\\s*\\(|\\bopen\\s*\\([^\\n]*\\||os\\.popen|subprocess\\.").within(sameUnit),

	// ── Network shells ──
	// Split per tool/idiom so each branch gets its own tight prefilter condition
	// and a small NFA instead of running every branch's {0,160} state machine
	// across the whole file when an unrelated tool word appears.
	v(classRevShellSh, "", `(?:ba|z|da)?sh\s+-i\b[^\n]{0,80}/dev/(?:tcp|udp)/`),
	v(classRevShellSh, "", `/dev/(?:tcp|udp)/[^\n]{0,80}(?:0>&1|<&1)`),
	v(classRevShellSh, "", `&>\s*/dev/(?:tcp|udp)/`),
	v(classRevShellSh, "", `\bexec\s+\d+<>\s*/dev/(?:tcp|udp)/`),
	v(classRevShellSh, "", `\bsh\s+<&\d+\s+>&\d+`),
	v(classRevShellSh, "", `mkfifo\b[^\n]{0,120}\|\s*(?:/bin/)?(?:ba|z|da)?sh\b`),
	v(classRevShellSh, "", `\bmkfifo\b[^\n]{0,160}(?:/bin/)?sh\b[^\n]{0,60}\|\s*(?:nc|ncat|netcat|telnet|openssl\s+s_client)\b`),
	v(classRevShellTool, "", `\b(?:nc|ncat|netcat)(?:\.exe)?\b[^\n]{0,80}\s-[ec]\s+(?:["']?(?:/bin/)?(?:ba|z|da)?sh\b|["']?cmd\b|["']?powershell\b)`),
	v(classRevShellTool, "", `\bsocat\b[^\n]{0,160}\b(?:TCP[46]?|TCP-LISTEN|OPENSSL|SSL|UDP)[:-][^\n]{0,160}\bEXEC:`+socatShell),
	v(classRevShellTool, "", `\bsocat\b[^\n]{0,160}\bEXEC:`+socatShell+`[^\n]{0,160}\b(?:TCP[46]?|TCP-LISTEN|OPENSSL|SSL)[:-]`),
	v(classRevShellTool, "", `\bcurl\b[^\n]{0,40}telnet://[^\n]{0,60}`),
	v(classRevShellTool, "", `\bsocket\s+-\w*p\s+['"]?/bin/`),
	v(classRevShellTool, "", `\btelnet\s+\S+\s+\d+\s*(?:<[^\n|]{0,60})?\|[^\n]{0,40}sh\b`),
	v(classRevShellTool, "", `\bopenssl\s+s_client\b[^\n]{0,120}\|\s*(?:/bin/)?(?:ba|z|da)?sh\b`),
	v(classRevShellTool, "|", `(?:/bin/)?(?:ba|z|da)?sh\b[^\n|]{0,60}\|\s*(?:nc|ncat|netcat|telnet|openssl\s+s_client)\b`),
	v(classRevShellTool, "", `\brcat\s+(?:connect|listen)\b[^\n]{0,40}\s(?:-s|--shell)\b`),
	v(classRevShellTool, "", `\bzmodload\s+zsh/net/tcp\b[^\n]{0,200}\bztcp\b`),
	v(classRevShellTool, "", `\bxterm\s+-display\s+[\w.:-]+:\d`),
	v(classRevShellTool, "", `\bwhois\s+-h\s+\S+\s+-p\s+\d+\s+["'`+"`"+`]?\s*(?:\$\(|`+"`"+`)`),
	v(classRevShellTool, "", `\bfinger\s+\S*@\S+\s*\|\s*(?:/bin/)?(?:ba)?sh\b`),
	v(classRevShellTool, "/inet", `/inet[46]?/(?:tcp|udp)/\d+/`, `\|&`),
	v(classRevShellPHP, "sock", `\b(?:fsockopen|pfsockopen|stream_socket_client|socket_create|socket_connect)\s*\(`,
		`\b(?:proc_open|shell_exec|passthru|popen|system|exec)\s*\(`, shellPath+`|disable_functions`).within(sameUnit),
	v(classRevShellPython, "socket", `\bsocket\.(?:socket|create_connection)\b`, `\bos\.dup2\b|\bpty\.spawn\b|\bsubprocess\.(?:Popen|call|run)\b`, shellPath).within(nearby),
	v(classStagerPython, "socket", `\.socket\s*\(`, `\.recv\(`, `\bexec\s*\(|\bPopen\s*\(\s*\w+\s*,\s*shell\s*=\s*True|\bos\.(?:system|popen)\s*\(\s*\w+\s*\)`).within(nearby),
	v(classRevShellPerl, "socket", `\buse\s+(?:IO::)?Socket\b|\bsocket\s*\(`, `\bopen\s*\(?\s*STD(?:IN|OUT|ERR)\s*,\s*["'][<>+]*&|\bexec\s*[({"']`, shellPath).within(sameUnit),
	v(classRevShellJava, "socket", `\bnew\s+(?:java\.net\.)?Socket\s*\(`, `Runtime\.getRuntime\(\)\.exec|\bProcessBuilder\b`, `getInputStream`).within(sameUnit),
	v(classRevShellPS, "getstream", `Net\.Sockets\b`, `\.GetStream\(\)`, `\biex\b|Invoke-Expression|cmd\.exe|powershell\.exe`),
	// The constructor is spelled the way Ruby spells it: tornado's TCPServer is
	// a Python class, and it is not this.
	v(classRevShellRuby, "tcp", `\bTCP(?:Socket|Server)\.(?:new|open)\b`, `\bexec\b|\bIO\.popen\b|\bspawn\s*\(|\bsystem\s*\(`, `\.(?:gets|accept|reopen)\b|=>\s*TCPSocket|`+shellPath).within(nearby),
	v(classRevShellLua, "socket", `require\s*\(?\s*["']socket["']`, `\bio\.popen\b|\bos\.execute\b`).within(sameUnit),
	v(classRevShellC, "socket", `\bsocket\s*\(`, `\bdup2\s*\(`, `\bexec[lv]p?e?\s*\(`, `/bin/(?:ba|z|da)?sh`).within(sameUnit),
	v(classRevShellC, "wsasocket", `\bWSASocket[AW]?\b`, `\bCreateProcess[AW]?\b`, `\bhStd(?:Input|Output)\b`),
	v(classRevShellManaged, "", `\bTcpClient\b|\bSocket\.connect\b|\bnet\.Dial\b|\bTcpStream::connect\b|\bnet\.(?:Socket|connect)\b|require\(\s*["']net["']\s*\)`,
		`\bProcess\.[Ss]tart\b|\bProcessStartInfo\b|\.StartInfo\b|\bexec\.Command\b|\bCommand::new\b|\bchild_process\b`,
		shellPath+`|\bRedirectStandard(?:Input|Output)\b`),
	v(classRevShellManaged, "sockets", `\busing\s+Sockets\b`, `\bconnect\s*\(`, `\brun\s*\(\s*pipeline\s*\(`),
	v(classRevShellManaged, "socket", `\[socket\s+\S+\s+\d+\]`, `\bexec\s+\$\w+`),

	// ── In-memory execution ──
	v(classMemLoader, "virtualalloc", `\bVirtualAlloc(?:Ex)?\b`, `\b(?:CreateThread|CreateRemoteThread|QueueUserAPC|NtCreateThreadEx|EnumWindows)\b`,
		`DllImport|Declare\s+(?:PtrSafe\s+)?Function|GetDelegateForFunctionPointer|Add-Type|GetProcAddress`),
	v(classReflectiveAPI, "", `Win32\.UnsafeNativeMethods|GetDelegateForFunctionPointer|DefineDynamicAssembly|DefinePInvokeMethod|GetNestedType\(\s*['"]NativeMethods`),
	v(classAssemblyLoad, "assembly", `Reflection\.Assembly\]::Load\(`, `FromBase64String|GzipStream|DeflateStream|DownloadData`),
	v(classPythonExecDecoded, "exec", `\b(?:exec|eval)\s*\([^\n]{0,200}(?:b64decode|decompress|fromhex|unhexlify|marshal\.loads)`),

	// ── Living off the land. A binary's name proves nothing, so each entry is
	// the abuse: a remote target on a binary with no business fetching one, a
	// script protocol handler, a credential dump, recovery being destroyed. The
	// weak tier is what is merely capable of proxying execution.
	v(classLOLDownload, "", `\bcertutil(?:\.exe)?\b[^\n]{0,80}[-/](?:urlcache|verifyctl)\b`),
	v(classLOLDownload, "", `\bbitsadmin(?:\.exe)?\b[^\n]{0,80}/(?:transfer|addfile)\b`),
	// Binary, switches only, then the target: prose naming a tool beside a
	// link is not a command.
	v(classLOLDownload, "", `\b(?:mshta|regsvr32|rundll32|wscript|cscript|cmstp|msdt|mmc|pcalua|forfiles|installutil|regasm|regsvcs|msbuild|ieexec|desktopimgdownldr|expand|extrac32|esentutl|makecab|cmdl32|mpcmdrun|hh)(?:\.exe)?(?:\s+[-/]\S+){0,6}\s+["']?(?:https?://|ftp://|\\\\\d{1,3}\.\d)`),
	// The other half of the same catalogue: a signed binary that takes a URL as
	// an ordinary argument and fetches it. The binary is named as an
	// executable and the URL is in its argument list, so prose that mentions
	// the word — a changelog's "Update", a Perl module's "Excel" — does not
	// match. These have no business with a URL at all.
	v(classLOLDownload, "http", `\b(?:msxsl|presentationhost|ecmangen|configsecuritypolicy|vslaunchbrowser|vsinstallexelauncher|certoc|fodhelper|computerdefaults|odbcconf)\.exe\b[^\n]{0,40}https?://`),
	// The same shape on a program that is given URLs all day: a browser opens
	// a page, Office opens a document on SharePoint, a Squirrel updater is
	// pointed at its release feed. LOLBAS lists them because the fetch can be
	// abused, and that makes one of these lines corroboration and no more.
	v(classLOLProxy, "http", `\b(?:msaccess|excel|visio|winword|powerpnt|mspub|squirrel|update|msedge|msedgewebview2)\.exe\b[^\n]{0,40}https?://`),
	// A system binary that copies a file is handed one on a share addressed by
	// number. The address is the point, as it is in the vector above: a file
	// server has a name.
	v(classLOLDownload, `\\`, `\bfindstr(?:\.exe)?\b[^\n]{0,80}\\\\\d{1,3}\.\d[^\n>]{0,120}>\s*\S|\breplace(?:\.exe)?\s+["']?\\\\\d{1,3}\.\d`),
	// A program run straight from a file share: the line starts with the UNC
	// path, or hands it to something that starts programs. A UNC path that is
	// an argument, a parameter's example or a download source is a path, and
	// an earlier form that matched any of them convicted Chocolatey's own
	// download helper for its documentation. Logon scripts run installers
	// from a share every day, so this corroborates.
	v(classLOLUNCRun, `\\`, `(?m)(?:^[ \t]*["']?|\b(?:start|call|Start-Process|Invoke-Item)\s+(?:-\w+\s+)?["']?|\s/[ck]\s+["']?)\\\\[a-z0-9._@-]+\\[^\\ \n"'][^ \n"']{0,120}\.exe\b`),
	v(classLOLExec, "", `\brundll32(?:\.exe)?\b[^\n]{0,80}(?:javascript:|vbscript:|mshtml|advpack\.dll[^\n]{0,40}(?:RegisterOCX|LaunchINFSection)|setupapi\.dll[^\n]{0,40}InstallHinfSection|zipfldr[^\n]{0,40}RouteTheCall|shell32\.dll[^\n]{0,40}ShellExec_RunDLL|pcwutl|shdocvw)`),
	v(classLOLExec, "", `\bregsvr32(?:\.exe)?\b[^\n]{0,80}/i:|\bmshta(?:\.exe)?\b[^\n]{0,40}(?:vbscript:|javascript:|about:)`),
	v(classLOLExec, "", `\bwmic(?:\.exe)?\b[^\n]{0,120}(?:process\s+call\s+create|/format:\s*["']?[^\s"']*[.:\\/])`),
	v(classLOLExec, "", `\binstallutil(?:\.exe)?\b[^\n]{0,80}/logfile=|\bcmstp(?:\.exe)?\b[^\n]{0,60}\.inf\b|\bforfiles(?:\.exe)?\b[^\n]{0,120}/c\s+["']?cmd|\bmavinject(?:\.exe)?\b[^\n]{0,60}/injectrunning`),
	v(classLOLExec, "", `ms-msdt:|\bmsdt(?:\.exe)?\b[^\n]{0,80}/(?:cab|af)\b|\bconhost(?:\.exe)?\b[^\n]{0,40}--headless|\bodbcconf(?:\.exe)?\b[^\n]{0,80}[/-][af]\b|\bwuauclt(?:\.exe)?\b[^\n]{0,60}/UpdateDeploymentProvider\b|\bftp(?:\.exe)?\s+-s:|\bdnscmd(?:\.exe)?\b[^\n]{0,60}/serverlevelplugindll`),
	// url.dll,FileProtocolHandler is how scripts open a browser on Windows
	// (measured: xdg-open), so it can only corroborate.
	v(classLOLProxy, "", `\brundll32(?:\.exe)?\b[^\n]{0,80}url\.dll[^\n]{0,40}(?:OpenURL|FileProtocolHandler)`),
	// A shell32 or shell-adjacent export that runs a file, and the other two
	// rundll32 exports the LOLBAS catalogue records.
	v(classLOLExec, "", `\brundll32(?:\.exe)?\b[^\n]{0,80}shell32\.dll[^\n]{0,40}Control_RunDLL|\brundll32(?:\.exe)?\b[^\n]{0,80}dfshim\.dll[^\n]{0,40}ShOpenVerbApplication|\brundll32(?:\.exe)?\b[^\n]{0,80}syssetup\.dll[^\n]{0,40}SetupInfObjectInstallAction`),
	// An environment variable that says where Windows and its shell are found
	// is redirected, and then a program is run from where it now points. The
	// variables that say where a user's own files are (APPDATA, USERPROFILE)
	// are redirected by build scripts to give a tool a clean profile, and are
	// not these.
	v(classEnvHijack, "set", `(?i)\bset\s+["']?(?:comspec|windir|systemroot|sysroot)\s*=\s*[^&\n]{0,120}&{1,2}\s*[^\n]{0,160}?(?:\bcmd(?:\.exe)?\b|\biex\b|Invoke-Expression|wscript|cscript|mshta|powershell|rundll32|regsvr32|msbuild|certutil|bitsadmin|desktopimgdownldr|iediagcmd)\b`),
	// A minifilter driver is unloaded by name. That is how a file-system
	// monitor is taken out of the way, and it is also how a backup or
	// antivirus product's own uninstaller removes its driver, so the line
	// corroborates.
	v(classSecurityDriver, "fltmc", `(?i)\bfltmc(?:\.exe)?\s+unload\s+[^\n]{0,60}`),
	v(classLOLProxy, "", `\b(?:pcalua|scriptrunner|syncappvpublishingserver|msiexec|verclsid|xwizard|ttdinject|tttracer|runscripthelper|presentationhost|dfsvc|msxsl|appvlp|bginfo|cdb|csi|rcsi|fsi|ntsd|sqlps|infdefaultinstall|atbroker|dxcap|gpscript|pnputil|diskshadow|csc|vbc|jsc|msconfig|regini|wsreset|fltmc|sdbinst|stordiag|wab|wlrmdr|remote|tar|at|schtasks|sc)(?:\.exe)\s+[-/]\S`),
	v(classLOLDump, "", `\breg(?:\.exe)?\s+save\s+["']?hklm\\(?:sam|security|system)\b|\bntdsutil(?:\.exe)?\b[^\n]{0,160}\bifm\b|\bvssadmin(?:\.exe)?\s+create\s+shadow\b`+
		`|\bcomsvcs(?:\.dll)?[^\n]{0,40}MiniDump\b|\bprocdump(?:64)?(?:\.exe)?\b[^\n]{0,60}\blsass|\besentutl(?:\.exe)?\b[^\n]{0,120}/vss\b|\bsqldumper(?:\.exe)?\b|\brdrleakdiag(?:\.exe)?\b|\bcreatedump(?:\.exe)?\b[^\n]{0,60}\s-[nfu]`),
	// The directory database itself: backed up with wbadmin or saved out of
	// the registry, so every account hash on the machine comes with it.
	v(classLOLDump, "ntds.dit", `(?i)wbadmin[^\n]{0,240}NTDS\.dit|reg(?:\.exe)?\s+save\s+["']?hklm\\security[^\n]{0,120}ntds\.dit`),
	// A process dumped to a file, whichever tool did it.
	v(classLOLDump, "dump", `(?i)\b(?:dump64|procdump|procdump64|createdump|livecreatedump)(?:\.exe)?\b[^\n]{0,80}\.dmp\b`),
	v(classLOLDecode, "", `\bcertutil(?:\.exe)?\b[^\n]{0,60}[-/](?:decode|decodehex|encode)\b`),
	v(classInhibitRecovery, "", `\bvssadmin(?:\.exe)?\s+delete\s+shadows\b|\bwmic(?:\.exe)?\s+shadowcopy\s+delete\b|\bwbadmin(?:\.exe)?\s+delete\b|\bbcdedit(?:\.exe)?\b[^\n]{0,60}(?:recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)`),

	// ── Evasive shell text and third-party command channels ──
	v(classDecodeExec, "", `\bbase64\s+(?:--decode|-d|-D)\b[^\n]{0,120}\|\s*(?:/bin/)?(?:ba|z|da)?sh\b`),
	v(classDecodeExec, "", `\bxxd\s+-r\b[^\n]{0,120}\|\s*(?:/bin/)?(?:ba|z|da)?sh\b`),
	v(classDecodeExec, "", `\|\s*rev\s*\|\s*(?:/bin/)?(?:ba|z|da)?sh\b`),
	v(classGlobObfuscation, "", `(?:^|[\s;|&(])/[?*]{1,3}/(?:[a-z]*[?*]+[a-z?*]*/)*[a-z]*[?*]+[a-z?*]*|[a-z]\$\{IFS\}[/\w$-]|\$IFS\$\d`).withGuard(mayHoldGlobObfuscation),
	// A command channel is a named third-party service, so this is the one place
	// a literal host list is the right shape: the service is the indicator. Four
	// groups — chat webhooks, reverse tunnels, paste/file drops and out-of-band
	// interaction hosts — all score low, because naming one corroborates and does
	// not convict. Kept out on purpose: raw.githubusercontent, gist, s3 and the
	// like, which carry far more benign traffic than malicious.
	v(classC2Service, "",
		// Chat / webhook sinks.
		`discord(?:app)?\.com/api/webhooks/|api\.telegram\.org/bot|hooks\.slack\.com/services/`+
			`|hooks\.zapier\.com/|\.ifttt\.com/trigger/|chat\.googleapis\.com/v1/spaces`+
			`|\.webhook\.office\.com/|outlook\.office\.com/webhook|open\.feishu\.cn/open-apis/bot`+
			`|qyapi\.weixin\.qq\.com/cgi-bin/webhook|oapi\.dingtalk\.com/robot/send|\bhookbin\.com\b|\.webhookrelay\.com\b`+
			// Reverse tunnels / ingress brokers.
			`|\.trycloudflare\.com|\.cfargotunnel\.com|\.ngrok(?:-free)?\.(?:io|app|dev)\b|\.serveo\.net|\.loca\.lt\b`+
			`|\.pinggy\.(?:io|link)\b|\.lhr\.life\b|\blocalhost\.run\b|\.bore\.pub\b|\.tunnelmole\.|\.telebit\.io\b`+
			`|\.packetriot\.(?:net|com)\b|\.loophole\.site\b|\.devtunnels\.ms\b|\.githubpreview\.dev\b|\.app\.github\.dev\b`+
			`|\.pagekite\.me\b|\.portmap\.(?:io|host)\b|\.tunnelto\.dev\b|\.localxpose\.io\b|\.loclx\.io\b|\.zrok\.io\b`+
			`|\.expose\.sh\b|\.sharedwithexpose\.com\b|\.jprq\.(?:io|live)\b`+
			// Paste / file drops.
			`|pastebin\.com/raw|paste\.ee/r/|\brentry\.co/|\bhastebin\.com/raw|\bhasteb\.in/|ghostbin\.(?:co|com)`+
			`|\b0x0\.st\b|\btermbin\.com\b|\bix\.io\b|\bdpaste\.(?:com|org)\b|\bcontrolc\.com\b|\bjustpaste\.it\b`+
			`|\bfile\.io\b|\bgofile\.io\b|\btemp\.sh\b|\boshi\.at\b|\bbashupload\.com\b|\bcatbox\.moe\b|\buguu\.se\b`+
			`|\bkeep\.sh\b|\bx0\.at\b|\btransfer\.sh\b|\bfiletransfer\.io\b|\btmpfiles\.org\b`+
			// Out-of-band interaction / request catchers.
			`|webhook\.site|\.interact\.sh\b|\.oast\.(?:pro|live|fun|site|online|me)\b|\.burpcollaborator\.net`+
			`|\bdnslog\.cn\b|\.ceye\.io\b|\brequestbin\b|\.pipedream\.net\b|\.requestcatcher\.com\b|\.beeceptor\.com\b`+
			`|\bmockbin\.(?:io|org)\b`),

	// ── PowerShell and Windows script tradecraft ──
	v(classAMSIBypass, "amsi", `AmsiUtils|amsiInitFailed|AmsiScanBuffer|amsiContext`),
	v(classDownloadExec, "", `(?:\biex\b|Invoke-Expression)[^\n]{0,200}(?:`+dlCall+`)|(?:`+dlCall+`)[^\n]{0,200}\|\s*(?:iex|Invoke-Expression)\b`).unless(trustedInstaller),
	v(classDecodeExec, "", `(?:\biex\b|Invoke-Expression)[^\n]{0,400}(?:FromBase64String|GzipStream|DeflateStream|SecureStringToBSTR)|(?:FromBase64String|GzipStream|DeflateStream)[^\n]{0,400}\|\s*(?:iex|Invoke-Expression)\b`),
	v(classCredAccess, "", `MiniDumpWriteDump|LsaEnumerateLogonSessions|LsaRetrievePrivateData|SamIConnect|\bcpassword\b|SECURITY\\Policy\\Secrets|UseLogonCredential|CredEnumerate|VaultEnumerate|PasswordVault\b|CryptUnprotect(?:Data|Memory)|ProtectedData\]::Unprotect|Win32_ShadowCopy|lsass(?:\.exe)?\b|SAM\\+SAM\\+Domains\\+Account|\bnetsh\s+wlan\b[^\n]{0,80}key\s*=\s*clear`),
	v(classTokenTheft, "", `\b(?:ImpersonateLoggedOnUser|DuplicateTokenEx|DuplicateToken|SetThreadToken|CreateProcessWithToken[AW]?|CreateProcessWithLogon[AW]?)\b`),
	v(classKeylogger, "", `\b(?:GetAsyncKeyState|SetWindowsHookEx[AW]?|GetKeyboardState)\b`, `\b(?:GetForegroundWindow|CallNextHookEx|GetWindowText[AW]?)\b`),
	v(classCapture, "", `\b(?:CopyFromScreen|mciSendString|waveInOpen)\b`),
	v(classLateral, "", `Win32_Process\b[^\n]{0,120}\bCreate\b|Invoke-WmiMethod[^\n]{0,160}\bCreate\b|\bOpenSCManager[AW]?\b`),
	v(classDefenseEvasion, "", `Set-MpPreference\s+-Disable|Add-MpPreference\s+-Exclusion|\bwevtutil(?:\.exe)?\s+cl\b|\bClear-EventLog\b|\bRemove-EventLog\b|\bauditpol(?:\.exe)?\s+/clear`),
	v(classDefenseEvasion, "eventlog", `\bTerminateThread\b`, `\beventlog\b`),
	v(classPersistence, "", `CurrentVersion\\Run\b|\bRegister-ScheduledTask\b|\bschtasks(?:\.exe)?\s+/create|Lsa\\?[^\n]{0,40}Security Packages|\bCreateShortcut\b`),
	v(classTimestomp, "", `\.(?:LastWriteTime|CreationTime|LastAccessTime)\s*=[^=]|SetFileTime\b`),
	v(classObfuscation, "", `-join\s*\[char|\[char\]\s*\d+\s*\+\s*\[char\]|-bxor\b|\[char\[\]\]\s*\(|\$env:comspec\[`),
	v(classProxy, "", `Net\.Sockets\b`, `\.Bind\(|AcceptTcpClient|\.BeginAccept\b|\.Listen\(`),
	v(classDCOMExec, "", `\bExecuteShellCommand\b|\bShellBrowserWindow\b|MMC20\.Application`, `\bGetTypeFromProgID\b|\bGetTypeFromCLSID\b|\bCreateInstance\b|\.Document\.`),
	v(classSQLShell, "xp_cmdshell", `sp_configure\b[^\n]{0,40}xp_cmdshell|\bexec(?:ute)?\s+(?:master\.+)?xp_cmdshell\b`),
	v(classGPPSecrets, "sysvol", `SYSVOL`, `\bcpassword\b|DefaultPassword`),
	v(classNTLMCraft, "ntlm", `NTLMSSP|HMACMD5|NTLM_hash`),
	v(classHiddenExec, "", `-WindowStyle\s+Hidden|\s-w(?:in)?\s+hidden\b`),
}

// scriptFilter is the condition of every expression in vectors, flattened, with
// start giving where each vector's expressions begin. It is built on first use
// because init functions in this package are still appending to vectors.
var scriptFilter = sync.OnceValue(func() (f struct {
	set   *prefilter.Set
	start []int
}) {
	var exprs []string
	f.start = make([]int, len(vectors))
	for i, vec := range vectors {
		f.start[i] = len(exprs)
		for _, re := range vec.all {
			exprs = append(exprs, re.String())
		}
	}
	f.set = prefilter.New(exprs)
	return f
})

// containsFoldASCII reports whether s contains the lower-case ASCII needle sub
// without allocating a lower-cased copy of s. When sub has no ASCII letters it
// reduces to a plain SIMD strings.Contains.
func containsFoldASCII(s, sub string) bool {
	if len(sub) == 0 {
		return true
	}
	if len(sub) > len(s) {
		return false
	}
	hasAlpha := false
	for i := 0; i < len(sub); i++ {
		if sub[i] >= 'a' && sub[i] <= 'z' {
			hasAlpha = true
			break
		}
	}
	if !hasAlpha {
		return strings.Contains(s, sub)
	}
	// Handle the two non-ASCII runes that fold to ASCII 's' and 'k' under (?i).
	if (strings.IndexByte(sub, 's') >= 0 && strings.Contains(s, "\u017f")) ||
		(strings.IndexByte(sub, 'k') >= 0 && strings.Contains(s, "\u212a")) {
		return true
	}
	lo0 := sub[0]
	hi0 := lo0
	if lo0 >= 'a' && lo0 <= 'z' {
		hi0 = lo0 - ('a' - 'A')
	}
	limit := len(s) - len(sub)
	for i := 0; i <= limit; {
		if lo0 == hi0 {
			off := strings.IndexByte(s[i:limit+1], lo0)
			if off < 0 {
				return false
			}
			i += off
		} else {
			c := s[i]
			if c != lo0 && c != hi0 {
				i++
				continue
			}
		}
		match := true
		for j := 1; j < len(sub); j++ {
			b := s[i+j]
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if b != sub[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
		i++
	}
	return false
}

func mayHoldGlobObfuscation(text string) bool {
	return strings.Contains(text, "/?") || strings.Contains(text, "/*") ||
		containsFoldASCII(text, "${ifs}") || containsFoldASCII(text, "$ifs$")
}

func (w *walker) scanScript(text, origin string) {
	if len(text) > maxScriptBytes {
		text = text[:maxScriptBytes]
	}
	filter := scriptFilter()
	hits := filter.set.Scan(text)
	defer hits.Release()
	for i, vec := range vectors {
		// Every expression in a vector has to match, so one that can't rules it out.
		if !hits.MayAll(filter.start[i], len(vec.all)) {
			continue
		}
		if vec.hint != "" && !containsFoldASCII(text, vec.hint) {
			continue
		}
		if vec.guard != nil && !vec.guard(text) {
			continue
		}
		if evidence, ok := vec.matchWithHits(text, hits, filter.start[i]); ok {
			w.add(vec.class, catalog[vec.class], origin, evidence)
		}
	}
	w.scanRequestFlows(text, origin)
}
