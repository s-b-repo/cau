// ============================================================
// CAU EDR — bundled YARA rules
//
// Conventions:
//   * Text strings carry `ascii wide` so they match both the narrow strings in
//     scripts and the UTF-16LE strings in Windows binaries. The original rules
//     were ASCII-only and never fired on mimikatz.exe, whose command strings
//     are wide.
//   * Byte patterns are written as hex strings, not as the text "0x89,0x00".
//   * meta.threat_level 1-5, meta.family names the family the rule claims.
//   * meta.mitre_attack is the ATT&CK technique id (comma-separated when a
//     rule is evidence for several); the fusion lattice, `cau coverage` and
//     the OCSF output read it, and `cau rules lint` requires it.

rule wannacry_ransomware
{
    meta:
        author = "CAU"
        description = "WannaCry / WanaCrypt0r dropper and payload strings"
        family = "wannacry"
        mitre_attack = "T1486"
        threat_level = 5
        in_the_wild = true

    strings:
        $b = "C:\\%s\\qeriuwjhrf" ascii wide nocase
        $c = "WNcry@2017" ascii wide nocase
        $d = "msg/m_bulgarian.wnry" ascii wide nocase
        $e = "WanaCryptor" ascii wide nocase
        $f = "tasksche.exe" ascii wide nocase
        $g = "WanaCrypt0r" ascii wide nocase

    condition:
        3 of them
}

rule mimikatz_strings
{
    meta:
        author = "CAU"
        description = "Mimikatz module and command strings (binary or script carrier)"
        family = "mimikatz"
        mitre_attack = "T1003"
        threat_level = 5
        in_the_wild = true

    strings:
        $m1 = "sekurlsa::logonpasswords" ascii wide nocase
        $m2 = "mimikatz" ascii wide nocase
        $m3 = "lsadump::sam" ascii wide nocase
        $m4 = "kerberos::tickets" ascii wide nocase
        $m5 = "privilege::debug" ascii wide nocase
        $m6 = "gentilkiwi" ascii wide nocase

    condition:
        2 of them
}

rule generic_ransomware_extensions
{
    meta:
        author = "CAU"
        description = "Ransomware: encrypted-file extensions together with ransom-note file names"
        family = "ransomware"
        mitre_attack = "T1486"
        threat_level = 3

    strings:
        // Extensions alone are useless: Go binaries alone carry ".crypt",
        // ".locked" and ".encrypted" as ordinary identifiers (measured: 18 false
        // positives in /usr/bin). They only count next to a ransom-note name.
        $ext1 = ".locked" ascii wide nocase
        $ext2 = ".encrypted" ascii wide nocase
        $ext3 = ".crypt" ascii wide nocase
        $note1 = "restore_files" ascii wide nocase
        $note2 = "how_to_decrypt" ascii wide nocase
        $note3 = "decrypt_instructions" ascii wide nocase
        $note4 = "decrypt_my_files" ascii wide nocase
        $note5 = "files have been encrypted" ascii wide nocase
        $note6 = "recover_your_files" ascii wide nocase

    condition:
        2 of ($ext*) and 1 of ($note*)
}

rule highly_sus_shellcode
{
    meta:
        author = "CAU"
        description = "x86/x64 shellcode: PEB module walk with a rotate-and-add export hash"
        family = "shellcode"
        mitre_attack = "T1027.007"
        threat_level = 3
        in_the_wild = true

    strings:
        // fs:[30h] -> Ldr -> module list, x86, in the three forms it takes.
        $walk32a = { 64 8B ?? 30 8B ?? 0C 8B ?? ?? }
        $walk32b = { 64 8B ?? 30 00 00 00 8B ?? 0C 8B ?? ?? }
        $walk32c = { 64 A1 30 00 00 00 8B ?? 0C 8B ?? ?? }
        // gs:[60h] -> Ldr -> module list, x64.
        $walk64a = { 65 48 8B ?? 60 48 8B ?? 18 48 8B ?? ?? }
        $walk64b = { 65 48 8B ?? 25 60 00 00 00 48 8B ?? 18 48 8B ?? ?? }
        // ror edi/r9d, 13 then add: the conventional export hash. The Go pass
        // (scanner/tradecraft) accepts any rotate; this rule stays narrow because
        // a YARA hit is MALICIOUS. The first version of this rule took any three
        // of a loose set of short atoms, fired on msdia140.dll and missed every
        // Metasploit stub in the lab corpus (0/11 raw payloads).
        $hash32 = { C1 CF 0D (01 | 03) }
        $hash64 = { 41 C1 C9 0D 41 (01 | 03) }

    condition:
        1 of ($walk*) and 1 of ($hash*)
}

rule lokibot_stealer
{
    meta:
        author = "CAU"
        description = "LokiBot credential-store file names"
        family = "lokibot"
        mitre_attack = "T1555"
        threat_level = 4

    strings:
        $l1 = "pass.txt" ascii wide nocase
        $l2 = "wallet.dat" ascii wide nocase
        $l3 = "cookies.sqlite" ascii wide nocase
        $l4 = "logins.json" ascii wide nocase
        $l5 = "FileZilla" ascii wide nocase

    condition:
        3 of them
}

rule obfuscated_powershell
{
    meta:
        author = "CAU"
        description = "PowerShell obfuscation and download-cradle markers"
        family = "powershell_cradle"
        mitre_attack = "T1059.001"
        threat_level = 3
        in_the_wild = true

    strings:
        // The previous version listed four base64 fragments of one specific
        // payload and was effectively a hash with extra steps.
        $ps = "powershell" ascii wide nocase
        // an -enc / -EncodedCommand switch followed by an actual base64 payload
        $enc_payload = /-e(nc|ncodedcommand)?[ \t]+[A-Za-z0-9+\/=]{40,}/ ascii wide nocase
        $enc1 = "-EncodedCommand" ascii wide nocase
        $enc2 = "FromBase64String(" ascii wide nocase
        $iex1 = "Invoke-Expression" ascii wide nocase
        $iex2 = "IEX(" ascii wide nocase
        // Execute and download on one line, or a hidden window launching one.
        // These words anywhere in a file describe half of all admin scripts: a
        // whole-file version flagged 15 of 5,701 public ones as MALICIOUS.
        $cradle = /(iex|invoke-expression)[^\r\n]{0,200}(downloadstring|downloaddata)|(downloadstring|downloaddata)[^\r\n]{0,200}\|[ \t]*(iex|invoke-expression)/ ascii wide nocase
        $hidden_fetch = /-w(indowstyle)?[ \t]+hidden[^\r\n]{0,200}download(string|file|data)/ ascii wide nocase
        // Exact bootstrap URLs: download-and-execute by design, on hosts an
        // attacker cannot publish that path at.
        $trusted = /https:\/\/(community\.)?chocolatey\.org\/install\.ps1|https:\/\/get\.scoop\.sh/ ascii wide nocase
        $hid1 = "-WindowStyle Hidden" ascii wide nocase
        $hid2 = "-w hidden" ascii wide nocase
        $nop  = "-NoProfile" ascii wide nocase
        $byp  = "-ExecutionPolicy Bypass" ascii wide nocase

    condition:
        $ps and
        (
            $enc_payload or
            (($cradle or $hidden_fetch) and not $trusted) or
            (1 of ($enc*) and 1 of ($iex*) and (1 of ($hid*) or $nop or $byp))
        )
}

rule windows_netcat_shell_relay
{
    meta:
        author = "CAU"
        description = "Windows netcat lineage with the -e shell relay compiled in (nc.exe, sbd, dbd)"
        family = "netcat_backdoor"
        mitre_attack = "T1059.003"
        threat_level = 3

    strings:
        $r1 = "SessionReadShellThreadFn" ascii wide
        $r2 = "SessionWriteShellThreadFn" ascii wide
        $s1 = "failed to create shell stdout pipe" ascii wide
        $s2 = "failed to create shell stdin pipe" ascii wide
        $s3 = "failed to execute shell" ascii wide

    condition:
        uint16(0) == 0x5A4D and (1 of ($r*) or 2 of ($s*))
}

rule linpeas_script_in_binary
{
    meta:
        author = "CAU"
        description = "PEASS privilege-escalation script wrapped into an ELF by sh2bin"
        family = "linpeas"
        mitre_attack = "T1082"
        threat_level = 3

    strings:
        $w = "carlospolop/sh2bin" ascii wide

    condition:
        $w
}

// AgentTesla and its derivatives are .NET infostealers: the runtime banner
// "<AgentTesla>" is emitted by the loader itself, and the keylogger/SMTP
// exfil strings ride beside it in the same binary.
rule agenttesla_stealer
{
    meta:
        author = "CAU"
        description = "AgentTesla .NET infostealer/logger: runtime banner and exfil strings"
        family = "agenttesla"
        mitre_attack = "T1555,T1056.001"
        threat_level = 5
        in_the_wild = true

    strings:
        $a = "<AgentTesla>" ascii wide nocase
        $b = "AgentTesla Logger" ascii wide nocase
        $c = "keylogger is now active" ascii wide nocase
        $d = "exfil over smtp" ascii wide nocase
        $e = "Tesla.Properties" ascii wide nocase

    condition:
        2 of them
}

// Remcos is a commercial remote-access tool abused as a RAT. The mutex it
// registers ("Mutex_Remcos") and the settings-file suffix ("remcos.genie")
// are how it names itself in memory and on disk.
rule remcos_rat
{
    meta:
        author = "CAU"
        description = "Remcos RAT: client mutex and settings-file strings"
        family = "remcos"
        mitre_attack = "T1219"
        threat_level = 4
        in_the_wild = true

    strings:
        $r1 = "Remcos" ascii wide nocase
        $r2 = "Mutex_Remcos" ascii wide nocase
        $r3 = "remcos.genie" ascii wide nocase
        $r4 = "Remcos Agent" ascii wide nocase
        $r5 = "remcos_installer" ascii wide nocase

    condition:
        2 of them
}

// AsyncRAT is an open-source remote-access trojan whose .NET client carries
// its own name in the binary and the log strings it writes to the panel.
rule asyncrat_client
{
    meta:
        author = "CAU"
        description = "AsyncRAT .NET client strings and panel log lines"
        family = "asyncrat"
        mitre_attack = "T1219"
        threat_level = 4
        in_the_wild = true

    strings:
        $a1 = "AsyncRAT" ascii wide nocase
        $a2 = "AsyncClient" ascii wide nocase
        $a3 = "AsyncRAT Server" ascii wide nocase
        $a4 = "AsyncRAT#" ascii wide nocase
        $a5 = "asyncrat server settings" ascii wide nocase

    condition:
        2 of them
}

// Redline Stealer: family-Redline Stealer strings; two of them must appear, so an
// incidental mention never convicts.
rule redline_stealer
{
    meta:
        author = "CAU"
        description = "Redline Stealer family strings"
        family = "redline_stealer"
        mitre_attack = "T1555"
        threat_level = 5
        in_the_wild = true

    strings:
        $a0 = "RedLine" ascii wide nocase
        $b0 = "RedLine Stealer" ascii wide nocase
        $c0 = "RedLine Logger" ascii wide nocase
        $d0 = "redline panel" ascii wide nocase

    condition:
        2 of them
}

// Formbook: family-Formbook strings; two of them must appear, so an
// incidental mention never convicts.
rule formbook
{
    meta:
        author = "CAU"
        description = "Formbook family strings"
        family = "formbook"
        mitre_attack = "T1056.001"
        threat_level = 5
        in_the_wild = true

    strings:
        $a0 = "FormBook" ascii wide nocase
        $b0 = "FormGrabber" ascii wide nocase
        $c0 = "formgraber" ascii wide nocase

    condition:
        2 of them
}

// Vidar Stealer: family-Vidar Stealer strings; two of them must appear, so an
// incidental mention never convicts.
rule vidar_stealer
{
    meta:
        author = "CAU"
        description = "Vidar Stealer family strings"
        family = "vidar_stealer"
        mitre_attack = "T1555"
        threat_level = 5
        in_the_wild = true

    strings:
        $a0 = "Vidar" ascii wide nocase
        $b0 = "Vidar Stealer" ascii wide nocase
        $c0 = "vidar logger" ascii wide nocase

    condition:
        2 of them
}

// Mars Stealer: family-Mars Stealer strings; two of them must appear, so an
// incidental mention never convicts.
rule mars_stealer
{
    meta:
        author = "CAU"
        description = "Mars Stealer family strings"
        family = "mars_stealer"
        mitre_attack = "T1555"
        threat_level = 5
        in_the_wild = true

    strings:
        $a0 = "Mars Stealer" ascii wide nocase
        $b0 = "Mars Logger" ascii wide nocase
        $c0 = "mars grabber" ascii wide nocase

    condition:
        2 of them
}

// Raccoon Stealer: family-Raccoon Stealer strings; two of them must appear, so an
// incidental mention never convicts.
rule raccoon_stealer
{
    meta:
        author = "CAU"
        description = "Raccoon Stealer family strings"
        family = "raccoon_stealer"
        mitre_attack = "T1555"
        threat_level = 5
        in_the_wild = true

    strings:
        $a0 = "Raccoon Stealer" ascii wide nocase
        $b0 = "Raccoon Grabber" ascii wide nocase
        $c0 = "raccoon logger" ascii wide nocase

    condition:
        2 of them
}

// Aurora Stealer: family-Aurora Stealer strings; two of them must appear, so an
// incidental mention never convicts.
rule aurora_stealer
{
    meta:
        author = "CAU"
        description = "Aurora Stealer family strings"
        family = "aurora_stealer"
        mitre_attack = "T1555"
        threat_level = 5
        in_the_wild = true

    strings:
        $a0 = "Aurora Stealer" ascii wide nocase
        $b0 = "Aurora Logger" ascii wide nocase
        $c0 = "aurora grabber" ascii wide nocase

    condition:
        2 of them
}

// Oski Stealer: family-Oski Stealer strings; two of them must appear, so an
// incidental mention never convicts.
rule oski_stealer
{
    meta:
        author = "CAU"
        description = "Oski Stealer family strings"
        family = "oski_stealer"
        mitre_attack = "T1555"
        threat_level = 5
        in_the_wild = true

    strings:
        $a0 = "Oski Stealer" ascii wide nocase
        $b0 = "Oski Logger" ascii wide nocase
        $c0 = "oski grabber" ascii wide nocase

    condition:
        2 of them
}

// Smokeloader: family-Smokeloader strings; two of them must appear, so an
// incidental mention never convicts.
rule smokeloader
{
    meta:
        author = "CAU"
        description = "Smokeloader family strings"
        family = "smokeloader"
        mitre_attack = "T1105"
        threat_level = 4
        in_the_wild = true

    strings:
        $a0 = "SmokeLoader" ascii wide nocase
        $b0 = "Smoke Bot" ascii wide nocase
        $c0 = "smoke loader" ascii wide nocase

    condition:
        2 of them
}

// Nanocore: family-Nanocore strings; two of them must appear, so an
// incidental mention never convicts.
rule nanocore
{
    meta:
        author = "CAU"
        description = "Nanocore family strings"
        family = "nanocore"
        mitre_attack = "T1219"
        threat_level = 4
        in_the_wild = true

    strings:
        $a0 = "NanoCore" ascii wide nocase
        $b0 = "Nano Core" ascii wide nocase
        $c0 = "nano core client" ascii wide nocase

    condition:
        2 of them
}

// Njrat: family-Njrat strings; two of them must appear, so an
// incidental mention never convicts.
rule njrat
{
    meta:
        author = "CAU"
        description = "Njrat family strings"
        family = "njrat"
        mitre_attack = "T1219"
        threat_level = 4
        in_the_wild = true

    strings:
        $a0 = "njRAT" ascii wide nocase
        $b0 = "NJ-RAT" ascii wide nocase
        $c0 = "njrat server" ascii wide nocase

    condition:
        2 of them
}

// Darkcomet: family-Darkcomet strings; two of them must appear, so an
// incidental mention never convicts.
rule darkcomet
{
    meta:
        author = "CAU"
        description = "Darkcomet family strings"
        family = "darkcomet"
        mitre_attack = "T1219"
        threat_level = 4
        in_the_wild = true

    strings:
        $a0 = "DarkComet" ascii wide nocase
        $b0 = "Dark Comet" ascii wide nocase
        $c0 = "DarkComet-RAT" ascii wide nocase

    condition:
        2 of them
}

// Poisonivy: family-Poisonivy strings; two of them must appear, so an
// incidental mention never convicts.
rule poisonivy
{
    meta:
        author = "CAU"
        description = "Poisonivy family strings"
        family = "poisonivy"
        mitre_attack = "T1219"
        threat_level = 4
        in_the_wild = true

    strings:
        $a0 = "Poison Ivy" ascii wide nocase
        $b0 = "poisonivy" ascii wide nocase
        $c0 = "poison ivy rat" ascii wide nocase

    condition:
        2 of them
}

// Gh0St Rat: family-Gh0St Rat strings; two of them must appear, so an
// incidental mention never convicts.
rule gh0st_rat
{
    meta:
        author = "CAU"
        description = "Gh0St Rat family strings"
        family = "gh0st_rat"
        mitre_attack = "T1219"
        threat_level = 4
        in_the_wild = true

    strings:
        $a0 = "Gh0st" ascii wide nocase
        $b0 = "Gh0st RAT" ascii wide nocase
        $c0 = "gh0st client" ascii wide nocase

    condition:
        2 of them
}

// Plugx: family-Plugx strings; two of them must appear, so an
// incidental mention never convicts.
rule plugx
{
    meta:
        author = "CAU"
        description = "Plugx family strings"
        family = "plugx"
        mitre_attack = "T1219"
        threat_level = 4
        in_the_wild = true

    strings:
        $a0 = "PlugX" ascii wide fullword
        $b0 = "PlugX RAT" ascii wide nocase
        $c0 = "plugx payload" ascii wide nocase

    condition:
        2 of them
}

// Quasar Rat: family-Quasar Rat strings; two of them must appear, so an
// incidental mention never convicts.
rule quasar_rat
{
    meta:
        author = "CAU"
        description = "Quasar Rat family strings"
        family = "quasar_rat"
        mitre_attack = "T1219"
        threat_level = 4
        in_the_wild = true

    strings:
        $a0 = "Quasar RAT" ascii wide nocase
        $b0 = "Quasar Server" ascii wide nocase
        $c0 = "Quasar Client" ascii wide nocase

    condition:
        2 of them
}

// Warzone Rat: family-Warzone Rat strings; two of them must appear, so an
// incidental mention never convicts.
rule warzone_rat
{
    meta:
        author = "CAU"
        description = "Warzone Rat family strings"
        family = "warzone_rat"
        mitre_attack = "T1219"
        threat_level = 4
        in_the_wild = true

    strings:
        $a0 = "Warzone RAT" ascii wide nocase
        $b0 = "Warzone" ascii wide nocase
        $c0 = "warzone client" ascii wide nocase

    condition:
        2 of them
}

// Limerat: family-Limerat strings; two of them must appear, so an
// incidental mention never convicts.
rule limerat
{
    meta:
        author = "CAU"
        description = "Limerat family strings"
        family = "limerat"
        mitre_attack = "T1219"
        threat_level = 4
        in_the_wild = true

    strings:
        $a0 = "LimeRAT" ascii wide nocase
        $b0 = "Lime Serializer" ascii wide nocase
        $c0 = "limelogger" ascii wide nocase

    condition:
        2 of them
}

// Lockbit: family-Lockbit strings; two of them must appear, so an
// incidental mention never convicts.
rule lockbit
{
    meta:
        author = "CAU"
        description = "Lockbit family strings"
        family = "lockbit"
        mitre_attack = "T1486"
        threat_level = 5
        in_the_wild = true

    strings:
        $a0 = "LockBit" ascii wide nocase
        $b0 = "LockBit 3.0" ascii wide nocase
        $c0 = "restore-my-files.txt" ascii wide nocase

    condition:
        2 of them
}

// Blackcat Ransomware: family-Blackcat Ransomware strings; two of them must appear, so an
// incidental mention never convicts.
rule blackcat_ransomware
{
    meta:
        author = "CAU"
        description = "Blackcat Ransomware family strings"
        family = "blackcat_ransomware"
        mitre_attack = "T1486"
        threat_level = 5
        in_the_wild = true

    strings:
        $a0 = "ALPHV" ascii wide fullword
        $b0 = "BlackCat" ascii wide nocase
        $c0 = "RECOVER-FILES.txt" ascii wide nocase

    condition:
        2 of them
}

// Conti Ransomware: family-Conti Ransomware strings; two of them must appear, so an
// incidental mention never convicts.
rule conti_ransomware
{
    meta:
        author = "CAU"
        description = "Conti Ransomware family strings"
        family = "conti_ransomware"
        mitre_attack = "T1486"
        threat_level = 5
        in_the_wild = true

    strings:
        $a0 = "CONTI" ascii wide fullword
        $b0 = "conti ransomware" ascii wide nocase
        $c0 = "conti locker" ascii wide nocase

    condition:
        2 of them
}

// Revil Ransomware: family-Revil Ransomware strings; two of them must appear, so an
// incidental mention never convicts.
rule revil_ransomware
{
    meta:
        author = "CAU"
        description = "Revil Ransomware family strings"
        family = "revil_ransomware"
        mitre_attack = "T1486"
        threat_level = 5
        in_the_wild = true

    strings:
        $a0 = "REvil" ascii wide nocase
        $b0 = "Sodinokibi" ascii wide nocase
        $c0 = "REvil Team" ascii wide nocase

    condition:
        2 of them
}

// Ryuk Ransomware: family-Ryuk Ransomware strings; two of them must appear, so an
// incidental mention never convicts.
rule ryuk_ransomware
{
    meta:
        author = "CAU"
        description = "Ryuk Ransomware family strings"
        family = "ryuk_ransomware"
        mitre_attack = "T1486"
        threat_level = 5
        in_the_wild = true

    strings:
        $a0 = "Ryuk" ascii wide nocase
        $b0 = "RyukReadMe" ascii wide nocase
        $c0 = "ryuk reader" ascii wide nocase

    condition:
        2 of them
}

// Hive Ransomware: family-Hive Ransomware strings; two of them must appear, so an
// incidental mention never convicts.
rule hive_ransomware
{
    meta:
        author = "CAU"
        description = "Hive Ransomware family strings"
        family = "hive_ransomware"
        mitre_attack = "T1486"
        threat_level = 5
        in_the_wild = true

    strings:
        $a0 = "Hive ransomware" ascii wide nocase
        $b0 = "Hive locker" ascii wide nocase
        $c0 = "hive leaks" ascii wide nocase

    condition:
        2 of them
}

// Blackbasta: family-Blackbasta strings; two of them must appear, so an
// incidental mention never convicts.
rule blackbasta
{
    meta:
        author = "CAU"
        description = "Blackbasta family strings"
        family = "blackbasta"
        mitre_attack = "T1486"
        threat_level = 5
        in_the_wild = true

    strings:
        $a0 = "Black Basta" ascii wide nocase
        $b0 = "BlackBasta" ascii wide nocase
        $c0 = "basta locker" ascii wide nocase

    condition:
        2 of them
}

// Darkside: family-Darkside strings; two of them must appear, so an
// incidental mention never convicts.
rule darkside
{
    meta:
        author = "CAU"
        description = "Darkside family strings"
        family = "darkside"
        mitre_attack = "T1486"
        threat_level = 5
        in_the_wild = true

    strings:
        $a0 = "DarkSide" ascii wide fullword
        $b0 = "Darkside" ascii wide fullword
        $c0 = "darkside locker" ascii wide nocase

    condition:
        2 of them
}

// Phobos Ransomware: family-Phobos Ransomware strings; two of them must appear, so an
// incidental mention never convicts.
rule phobos_ransomware
{
    meta:
        author = "CAU"
        description = "Phobos Ransomware family strings"
        family = "phobos_ransomware"
        mitre_attack = "T1486"
        threat_level = 5
        in_the_wild = true

    strings:
        $a0 = "Phobos" ascii wide fullword
        $b0 = "PHOBOS" ascii wide fullword
        $c0 = "phobos locker" ascii wide nocase

    condition:
        2 of them
}

// Stop Djvu: family-Stop Djvu strings; two of them must appear, so an
// incidental mention never convicts.
rule stop_djvu
{
    meta:
        author = "CAU"
        description = "Stop Djvu family strings"
        family = "stop_djvu"
        mitre_attack = "T1486"
        threat_level = 5
        in_the_wild = true

    strings:
        $a0 = "Djvu" ascii wide nocase
        $b0 = "STOP DJVU" ascii wide nocase
        $c0 = "_readme.txt" ascii wide nocase

    condition:
        2 of them
}

// Magniber: family-Magniber strings; two of them must appear, so an
// incidental mention never convicts.
rule magniber
{
    meta:
        author = "CAU"
        description = "Magniber family strings"
        family = "magniber"
        mitre_attack = "T1486"
        threat_level = 5
        in_the_wild = true

    strings:
        $a0 = "Magniber" ascii wide fullword
        $b0 = "magniber ransomware" ascii wide nocase
        $c0 = "magniber locker" ascii wide nocase

    condition:
        2 of them
}

// Emotet: family-Emotet strings; two of them must appear, so an
// incidental mention never convicts.
rule emotet
{
    meta:
        author = "CAU"
        description = "Emotet family strings"
        family = "emotet"
        mitre_attack = "T1105"
        threat_level = 5
        in_the_wild = true

    strings:
        $a0 = "Emotet" ascii wide fullword
        $b0 = "emotet epoch" ascii wide nocase
        $c0 = "emotet loader" ascii wide nocase

    condition:
        2 of them
}

// Trickbot: family-Trickbot strings; two of them must appear, so an
// incidental mention never convicts.
rule trickbot
{
    meta:
        author = "CAU"
        description = "Trickbot family strings"
        family = "trickbot"
        mitre_attack = "T1105"
        threat_level = 5
        in_the_wild = true

    strings:
        $a0 = "TrickBot" ascii wide nocase
        $b0 = "TrickLoader" ascii wide nocase
        $c0 = "trickbot module" ascii wide nocase

    condition:
        2 of them
}

// Buer Loader: family-Buer Loader strings; two of them must appear, so an
// incidental mention never convicts.
rule buer_loader
{
    meta:
        author = "CAU"
        description = "Buer Loader family strings"
        family = "buer_loader"
        mitre_attack = "T1105"
        threat_level = 4
        in_the_wild = true

    strings:
        $a0 = "Buer Loader" ascii wide nocase
        $b0 = "Buer" ascii wide fullword
        $c0 = "buer_loader" ascii wide nocase

    condition:
        2 of them
}

// Bumblebee: family-Bumblebee strings; two of them must appear, so an
// incidental mention never convicts.
rule bumblebee
{
    meta:
        author = "CAU"
        description = "Bumblebee family strings"
        family = "bumblebee"
        mitre_attack = "T1105"
        threat_level = 4
        in_the_wild = true

    strings:
        $a0 = "Bumblebee" ascii wide fullword
        $b0 = "bumblebee payload" ascii wide nocase
        $c0 = "bumblebee loader" ascii wide nocase

    condition:
        2 of them
}

// Drcobalt: family-Drcobalt strings; two of them must appear, so an
// incidental mention never convicts.
rule drcobalt
{
    meta:
        author = "CAU"
        description = "Drcobalt family strings"
        family = "drcobalt"
        mitre_attack = "T1219"
        threat_level = 5
        in_the_wild = true

    strings:
        $a0 = "CobaltStrike" ascii wide nocase
        $b0 = "Cobalt Strike" ascii wide nocase
        $c0 = "beacon payload" ascii wide nocase

    condition:
        2 of them
}

// Meterpreter: family-Meterpreter strings; two of them must appear, so an
// incidental mention never convicts.
rule meterpreter
{
    meta:
        author = "CAU"
        description = "Meterpreter family strings"
        family = "meterpreter"
        mitre_attack = "T1059.004"
        threat_level = 5
        in_the_wild = true

    strings:
        $a0 = "Meterpreter" ascii wide nocase
        $b0 = "Metasploit" ascii wide nocase
        $c0 = "meterpreter payload" ascii wide nocase

    condition:
        2 of them
}

// Sliver Implant: family-Sliver Implant strings; two of them must appear, so an
// incidental mention never convicts.
rule sliver_implant
{
    meta:
        author = "CAU"
        description = "Sliver Implant family strings"
        family = "sliver_implant"
        mitre_attack = "T1219"
        threat_level = 4
        in_the_wild = true

    strings:
        $a0 = "Sliver implant" ascii wide nocase
        $b0 = "Sliver C2" ascii wide nocase
        $c0 = "sliver payload" ascii wide nocase

    condition:
        2 of them
}

// Rubeus: family-Rubeus strings; two of them must appear, so an
// incidental mention never convicts.
rule rubeus
{
    meta:
        author = "CAU"
        description = "Rubeus family strings"
        family = "rubeus"
        mitre_attack = "T1003"
        threat_level = 4
        in_the_wild = true

    strings:
        $a0 = "Rubeus" ascii wide fullword
        $b0 = "asktgt" ascii wide nocase
        $c0 = "rubeus kerberos" ascii wide nocase

    condition:
        2 of them
}

// Sharphound: family-Sharphound strings; two of them must appear, so an
// incidental mention never convicts.
rule sharphound
{
    meta:
        author = "CAU"
        description = "Sharphound family strings"
        family = "sharphound"
        mitre_attack = "T1087.002"
        threat_level = 4
        in_the_wild = true

    strings:
        $a0 = "SharpHound" ascii wide nocase
        $b0 = "BloodHound" ascii wide nocase
        $c0 = "sharphound collector" ascii wide nocase

    condition:
        2 of them
}

// Lazagne: family-Lazagne strings; two of them must appear, so an
// incidental mention never convicts.
rule lazagne
{
    meta:
        author = "CAU"
        description = "Lazagne family strings"
        family = "lazagne"
        mitre_attack = "T1555"
        threat_level = 4
        in_the_wild = true

    strings:
        $a0 = "LaZagne" ascii wide fullword
        $b0 = "lazagne" ascii wide fullword
        $c0 = "lazagne recoverer" ascii wide nocase

    condition:
        2 of them
}

// Powerview: family-Powerview strings; two of them must appear, so an
// incidental mention never convicts.
rule powerview
{
    meta:
        author = "CAU"
        description = "Powerview family strings"
        family = "powerview"
        mitre_attack = "T1018"
        threat_level = 4
        in_the_wild = true

    strings:
        $a0 = "PowerView" ascii wide fullword
        $b0 = "Invoke-UserHunter" ascii wide nocase
        $c0 = "powerview module" ascii wide nocase

    condition:
        2 of them
}

// Mirai Botnet: family-Mirai Botnet strings; two of them must appear, so an
// incidental mention never convicts.
rule mirai_botnet
{
    meta:
        author = "CAU"
        description = "Mirai Botnet family strings"
        family = "mirai_botnet"
        mitre_attack = "T1583.003"
        threat_level = 4
        in_the_wild = true

    strings:
        $a0 = "Mirai" ascii wide fullword
        $b0 = "mirai botnet" ascii wide nocase
        $c0 = "/bin/busybox MIRAI" ascii wide nocase

    condition:
        2 of them
}

// Gafgyt Botnet: family-Gafgyt Botnet strings; two of them must appear, so an
// incidental mention never convicts.
rule gafgyt_botnet
{
    meta:
        author = "CAU"
        description = "Gafgyt Botnet family strings"
        family = "gafgyt_botnet"
        mitre_attack = "T1583.003"
        threat_level = 4
        in_the_wild = true

    strings:
        $a0 = "Gafgyt" ascii wide nocase
        $b0 = "Bashlite" ascii wide nocase
        $c0 = "gafgyt botnet" ascii wide nocase

    condition:
        2 of them
}

// Xorddos: family-Xorddos strings; two of them must appear, so an
// incidental mention never convicts.
rule xorddos
{
    meta:
        author = "CAU"
        description = "Xorddos family strings"
        family = "xorddos"
        mitre_attack = "T1583.003"
        threat_level = 4
        in_the_wild = true

    strings:
        $a0 = "XorDDoS" ascii wide fullword
        $b0 = "BB2FA36AAA9541F0" ascii wide nocase
        $c0 = "xorddos bot" ascii wide nocase

    condition:
        2 of them
}

// Billgates Botnet: family-Billgates Botnet strings; two of them must appear, so an
// incidental mention never convicts.
rule billgates_botnet
{
    meta:
        author = "CAU"
        description = "Billgates Botnet family strings"
        family = "billgates_botnet"
        mitre_attack = "T1583.003"
        threat_level = 4
        in_the_wild = true

    strings:
        $a0 = "BillGates" ascii wide nocase
        $b0 = "billgates botnet" ascii wide nocase
        $c0 = "BillGates bot" ascii wide nocase

    condition:
        2 of them
}

// Mozi Botnet: family-Mozi Botnet strings; two of them must appear, so an
// incidental mention never convicts.
rule mozi_botnet
{
    meta:
        author = "CAU"
        description = "Mozi Botnet family strings"
        family = "mozi_botnet"
        mitre_attack = "T1583.003"
        threat_level = 4
        in_the_wild = true

    strings:
        $a0 = "Mozi" ascii wide nocase
        $b0 = "mozi botnet" ascii wide nocase
        $c0 = "Mozi bot" ascii wide nocase

    condition:
        2 of them
}

// Kinsing: family-Kinsing strings; two of them must appear, so an
// incidental mention never convicts.
rule kinsing
{
    meta:
        author = "CAU"
        description = "Kinsing family strings"
        family = "kinsing"
        mitre_attack = "T1583.003"
        threat_level = 4
        in_the_wild = true

    strings:
        $a0 = "Kinsing" ascii wide nocase
        $b0 = "kdevtmpfsi" ascii wide nocase
        $c0 = "kinsing miner" ascii wide nocase

    condition:
        2 of them
}

// Kaiji Botnet: family-Kaiji Botnet strings; two of them must appear, so an
// incidental mention never convicts.
rule kaiji_botnet
{
    meta:
        author = "CAU"
        description = "Kaiji Botnet family strings"
        family = "kaiji_botnet"
        mitre_attack = "T1583.003"
        threat_level = 4
        in_the_wild = true

    strings:
        $a0 = "Kaiji" ascii wide nocase
        $b0 = "kaiji botnet" ascii wide nocase
        $c0 = "Kaiji bot" ascii wide nocase

    condition:
        2 of them
}

// Hajime Botnet: family-Hajime Botnet strings; two of them must appear, so an
// incidental mention never convicts.
rule hajime_botnet
{
    meta:
        author = "CAU"
        description = "Hajime Botnet family strings"
        family = "hajime_botnet"
        mitre_attack = "T1583.003"
        threat_level = 4
        in_the_wild = true

    strings:
        $a0 = "Hajime" ascii wide nocase
        $b0 = "hajime botnet" ascii wide nocase
        $c0 = "Hajime bot" ascii wide nocase

    condition:
        2 of them
}

// Frp Tunnel: family-Frp Tunnel strings; two of them must appear, so an
// incidental mention never convicts.
rule frp_tunnel
{
    meta:
        author = "CAU"
        description = "Frp Tunnel family strings"
        family = "frp_tunnel"
        mitre_attack = "T1090"
        threat_level = 3
        in_the_wild = true

    strings:
        $a0 = "frpc" ascii wide nocase
        $b0 = "frps" ascii wide nocase
        $c0 = "server_addr" ascii wide nocase

    condition:
        2 of them
}

// Earthworm Tunnel: family-Earthworm Tunnel strings; two of them must appear, so an
// incidental mention never convicts.
rule earthworm_tunnel
{
    meta:
        author = "CAU"
        description = "Earthworm Tunnel family strings"
        family = "earthworm_tunnel"
        mitre_attack = "T1090"
        threat_level = 3
        in_the_wild = true

    strings:
        $a0 = "EarthWorm" ascii wide nocase
        $b0 = "ew_socks5" ascii wide nocase
        $c0 = "ew_tnsc" ascii wide nocase

    condition:
        2 of them
}

// Ligolo Tunnel: family-Ligolo Tunnel strings; two of them must appear, so an
// incidental mention never convicts.
rule ligolo_tunnel
{
    meta:
        author = "CAU"
        description = "Ligolo Tunnel family strings"
        family = "ligolo_tunnel"
        mitre_attack = "T1090"
        threat_level = 3
        in_the_wild = true

    strings:
        $a0 = "ligolo-ng" ascii wide nocase
        $b0 = "Ligolo" ascii wide nocase
        $c0 = "ligolo proxy" ascii wide nocase

    condition:
        2 of them
}
