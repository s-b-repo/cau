// High-signal, format-anchored Linux & offensive-tradecraft YARA rules.
// Every ELF rule requires ELF magic (uint32(0) == 0x464c457f) plus multiple
// structural or behavioral anchors so benign system binaries in /usr/bin never
// false-positive.

rule linux_bpfdoor_implant
{
    meta:
        author = "CAU"
        description = "BPFDoor passive raw-socket Linux backdoor implant markers"
        family = "bpfdoor"
        mitre_attack = "T1014"
        threat_level = 5
        in_the_wild = true

    strings:
        $pid1 = "/var/run/haldrund.pid" ascii wide
        $pid2 = "/var/run/initd.lock" ascii wide
        $pid3 = "kdmtmpflush" ascii wide
        $env1 = "MYSQL_HISTFILE=/dev/null" ascii wide
        $cmd1 = "justforfun" ascii wide
        $mas1 = "/usr/sbin/abrtd" ascii wide
        $mas2 = "/sbin/udevd -d" ascii wide

    condition:
        uint32(0) == 0x464c457f and
        (2 of ($pid*, $env1, $cmd1) or (1 of ($pid*, $cmd1) and 1 of ($mas*)))
}

rule linux_xmrig_cryptominer
{
    meta:
        author = "CAU"
        description = "Linux ELF cryptocurrency miner (XMRig / RandomX Stratum client)"
        family = "xmrig"
        mitre_attack = "T1496"
        threat_level = 4
        in_the_wild = true

    strings:
        $s1 = "stratum+tcp://" ascii wide
        $s2 = "stratum+ssl://" ascii wide
        $s3 = "--donate-level" ascii wide
        $s4 = "randomx/wow" ascii wide
        $s5 = "rx/0" ascii wide fullword
        $s6 = "mining.subscribe" ascii wide
        $s7 = "cryptonight" ascii wide nocase

    condition:
        uint32(0) == 0x464c457f and 1 of ($s1, $s2, $s6) and 2 of ($s3, $s4, $s5, $s7)
}

rule linux_kinsing_dropper_elf
{
    meta:
        author = "CAU"
        description = "Kinsing Linux cloud/container malware and kdevtmpfsi dropper"
        family = "kinsing"
        mitre_attack = "T1583.003"
        threat_level = 5
        in_the_wild = true

    strings:
        $a = "kdevtmpfsi" ascii wide
        $b = "/tmp/kinsing" ascii wide
        $c = "/var/tmp/kinsing" ascii wide
        $d = "libsystem.so" ascii wide
        $e = "unkillable" ascii wide

    condition:
        uint32(0) == 0x464c457f and 2 of them
}

rule linux_ld_preload_rootkit_so
{
    meta:
        author = "CAU"
        description = "Linux LD_PRELOAD userland rootkit hooking readdir/getdents via RTLD_NEXT"
        family = "ld_preload_rootkit"
        mitre_attack = "T1574.006"
        threat_level = 5
        in_the_wild = true

    strings:
        $api1 = "dlsym" ascii wide fullword
        $api2 = "readdir64" ascii wide fullword
        $api3 = "getdents64" ascii wide fullword
        $ind1 = "/etc/ld.so.preload" ascii wide
        $ind2 = "MAGIC_GID" ascii wide
        $ind3 = "MAGIC_PREFIX" ascii wide
        $ind4 = "HIDE_PORT" ascii wide
        $ind5 = "ld_preload_hide" ascii wide nocase

    condition:
        uint32(0) == 0x464c457f and $api1 and 1 of ($api2, $api3) and 2 of ($ind*)
}

rule linux_memfd_fileless_loader
{
    meta:
        author = "CAU"
        description = "Linux ELF fileless execution loader using memfd_create + fexecve / proc self fd"
        family = "memfd_loader"
        mitre_attack = "T1620"
        threat_level = 4
        in_the_wild = true

    strings:
        $m1 = "memfd_create" ascii wide fullword
        $m2 = "fexecve" ascii wide fullword
        $m3 = "/proc/self/fd/%d" ascii wide
        $s1 = "kworker/u" ascii wide
        $s2 = "[kworker/" ascii wide
        $s3 = "prctl" ascii wide fullword

    condition:
        uint32(0) == 0x464c457f and $m1 and 1 of ($m2, $m3) and $s3 and 1 of ($s1, $s2)
}

rule linux_ebpf_rootkit_implant
{
    meta:
        author = "CAU"
        description = "Linux eBPF rootkit combining bpf_probe_write_user with directory/syscall hiding"
        family = "ebpf_rootkit"
        mitre_attack = "T1014"
        threat_level = 5
        in_the_wild = true

    strings:
        $b1 = "bpf_probe_write_user" ascii wide
        $b2 = "bpf_override_return" ascii wide
        $h1 = "sys_exit_getdents64" ascii wide
        $h2 = "sys_enter_getdents64" ascii wide
        $h3 = "sys_enter_kill" ascii wide
        $h4 = "hide_pid" ascii wide
        $h5 = "evil_pid" ascii wide

    condition:
        uint32(0) == 0x464c457f and 1 of ($b1, $b2) and 2 of ($h*)
}

rule linux_sliver_go_implant
{
    meta:
        author = "CAU"
        description = "Sliver C2 Go implant compiled for Linux ELF"
        family = "sliver_implant"
        mitre_attack = "T1219"
        threat_level = 5
        in_the_wild = true

    strings:
        $a = "bishopfox/sliver/implant" ascii wide
        $b = "sliverpb.Envelope" ascii wide
        $c = "sliverpb.BeaconTasks" ascii wide
        $d = "implant/sliver/transports" ascii wide

    condition:
        uint32(0) == 0x464c457f and 2 of them
}

rule linux_cobalt_strike_crossc2
{
    meta:
        author = "CAU"
        description = "CrossC2 Linux ELF Beacon implant for Cobalt Strike"
        family = "drcobalt"
        mitre_attack = "T1219"
        threat_level = 5
        in_the_wild = true

    strings:
        $a = "CrossC2" ascii wide fullword
        $b = "cc2_rebind_dynamic_lib" ascii wide
        $c = "beacon_sleep" ascii wide
        $d = "crossc2_load" ascii wide nocase

    condition:
        uint32(0) == 0x464c457f and 2 of them
}

rule linux_pam_backdoor_implant
{
    meta:
        author = "CAU"
        description = "Malicious Linux PAM module with credential harvesting or magic-password backdoor"
        family = "pam_backdoor"
        mitre_attack = "T1556.003"
        threat_level = 5
        in_the_wild = true

    strings:
        $p1 = "pam_sm_authenticate" ascii wide fullword
        $p2 = "pam_get_authtok" ascii wide fullword
        $x1 = "/tmp/.pam_log" ascii wide
        $x2 = "/var/tmp/.sshd" ascii wide
        $x3 = "PAM_BACKDOOR" ascii wide nocase
        $x4 = "MAGIC_PASSWORD" ascii wide nocase
        $x5 = "/dev/shm/.creds" ascii wide

    condition:
        uint32(0) == 0x464c457f and $p1 and $p2 and 1 of ($x*)
}

rule linux_webshell_php_eval_backdoor
{
    meta:
        author = "CAU"
        description = "Obfuscated PHP webshell executing attacker-supplied request payloads"
        family = "php_webshell"
        mitre_attack = "T1505.003"
        threat_level = 5
        in_the_wild = true

    strings:
        $php = "<?php" ascii wide nocase
        $dec1 = "base64_decode(" ascii wide nocase
        $dec2 = "gzinflate(" ascii wide nocase
        $dec3 = "str_rot13(" ascii wide nocase
        $exec1 = "eval(" ascii wide nocase
        $exec2 = "shell_exec(" ascii wide nocase
        $exec3 = "passthru(" ascii wide nocase
        $exec4 = "proc_open(" ascii wide nocase
        $in1 = "$_POST[" ascii wide
        $in2 = "$_REQUEST[" ascii wide
        $in3 = "$_COOKIE[" ascii wide

    condition:
        filesize < 512KB and $php and 1 of ($dec*) and 1 of ($exec*) and 1 of ($in*)
}

rule linux_reverse_shell_dropper_script
{
    meta:
        author = "CAU"
        description = "Unix shell dropper combining download-and-execute with interactive /dev/tcp reverse shell"
        family = "shell_dropper"
        mitre_attack = "T1059.004"
        threat_level = 4
        in_the_wild = true

    strings:
        $rev1 = "/dev/tcp/" ascii wide
        $rev2 = "bash -i >&" ascii wide
        $rev3 = "0>&1" ascii wide
        $dl1 = "curl -fsSL" ascii wide
        $dl2 = "wget -qO-" ascii wide
        $dl3 = "chmod +x /tmp/" ascii wide
        $dl4 = "chmod +x /dev/shm/" ascii wide

    condition:
        filesize < 128KB and uint16(0) == 0x2123 and 2 of ($rev*) and 1 of ($dl*)
}

rule linux_cloud_imds_credential_stealer
{
    meta:
        author = "CAU"
        description = "Multi-cloud instance metadata credential harvester targeting AWS/GCP/Azure IMDS"
        family = "cloud_imds_stealer"
        mitre_attack = "T1552.005"
        threat_level = 4
        in_the_wild = true

    strings:
        $aws = "169.254.169.254/latest/meta-data/iam/security-credentials" ascii wide
        $gcp = "metadata.google.internal/computeMetadata/v1/instance/service-accounts" ascii wide
        $az = "169.254.169.254/metadata/identity/oauth2/token" ascii wide
        $ex1 = "curl -s -X POST" ascii wide
        $ex2 = "base64 -w0" ascii wide

    condition:
        filesize < 5MB and (2 of ($aws, $gcp, $az) or (1 of ($aws, $gcp, $az) and 1 of ($ex*)))
}

rule linux_systemd_persistence_dropper
{
    meta:
        author = "CAU"
        description = "Dropper script installing a persistent systemd unit pointing to /tmp or /dev/shm"
        family = "systemd_dropper"
        mitre_attack = "T1543.002"
        threat_level = 4
        in_the_wild = true

    strings:
        $u1 = "/etc/systemd/system/" ascii wide
        $u2 = "systemctl enable --now" ascii wide
        $u3 = "ExecStart=/tmp/" ascii wide
        $u4 = "ExecStart=/dev/shm/" ascii wide
        $u5 = "ExecStart=/var/tmp/" ascii wide

    condition:
        filesize < 256KB and $u1 and $u2 and 1 of ($u3, $u4, $u5)
}

rule linux_ssh_authorized_keys_backdoor
{
    meta:
        author = "CAU"
        description = "Persistence script locking an injected SSH authorized_keys entry with chattr +i"
        family = "ssh_backdoor"
        mitre_attack = "T1098.004"
        threat_level = 4
        in_the_wild = true

    strings:
        $k1 = "authorized_keys" ascii wide
        $k2 = "chattr +i" ascii wide
        $k3 = "ssh-ed25519 AAAA" ascii wide
        $k4 = "ssh-rsa AAAAB3NzaC1yc2E" ascii wide
        $k5 = "/root/.ssh" ascii wide

    condition:
        filesize < 256KB and $k1 and $k2 and 1 of ($k3, $k4) and $k5
}

rule linux_defense_impairment_script
{
    meta:
        author = "CAU"
        description = "Linux defense impairment script disabling firewall, auditd, and SELinux/AppArmor together"
        family = "defense_impair"
        mitre_attack = "T1562.001"
        threat_level = 4
        in_the_wild = true

    strings:
        $a = "setenforce 0" ascii wide
        $b = "systemctl stop auditd" ascii wide
        $c = "systemctl disable auditd" ascii wide
        $d = "iptables -F" ascii wide
        $e = "ufw disable" ascii wide
        $f = "history -c" ascii wide
        $g = "unset HISTFILE" ascii wide

    condition:
        filesize < 256KB and 1 of ($a, $b, $c) and 1 of ($d, $e) and 1 of ($f, $g)
}
