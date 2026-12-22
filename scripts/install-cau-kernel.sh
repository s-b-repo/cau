#!/usr/bin/env bash
# install-cau-kernel.sh — pinned, fail-closed installer for the companion
# cau-kernel BPF-LSM execution and network-shell guards alongside CAU EDR.
#
# Usage:
#   scripts/install-cau-kernel.sh --check-only
#   sudo scripts/install-cau-kernel.sh [--mode audit|deny] [--enable-fileguard]
#   sudo scripts/install-cau-kernel.sh --from-dir /path/to/offline-bundle
#   scripts/install-cau-kernel.sh --dry-run
set -euo pipefail

VERSION="0.1.0"
REPO="s-b-repo/cau-kernel"
BASE_URL="https://github.com/${REPO}/releases/download/v${VERSION}"
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(dirname -- "$SCRIPT_DIR")
PIN_FILE="${REPO_ROOT}/packaging/kernel/SHA256SUMS.pinned"

CHECK_ONLY=0
DRY_RUN=0
ENABLE_FILEGUARD=0
ALLOW_ARCH_MISMATCH=0
GUARD_MODE="audit"
FROM_DIR=""
PREFIX="/usr"
SYSTEMD_DIR="/etc/systemd/system"

need_arg() {
    if [ "$#" -lt 2 ]; then
        echo "install-cau-kernel: $1 requires a value" >&2
        exit 2
    fi
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --check-only) CHECK_ONLY=1; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        --enable-fileguard) ENABLE_FILEGUARD=1; shift ;;
        --allow-arch-mismatch) ALLOW_ARCH_MISMATCH=1; shift ;;
        --mode)
            need_arg "$@"
            GUARD_MODE="$2"
            case "$GUARD_MODE" in
                audit|deny) ;;
                *) echo "install-cau-kernel: --mode must be audit or deny" >&2; exit 2 ;;
            esac
            shift 2
            ;;
        --from-dir) need_arg "$@"; FROM_DIR="$2"; shift 2 ;;
        --prefix) need_arg "$@"; PREFIX="$2"; shift 2 ;;
        --systemd-dir) need_arg "$@"; SYSTEMD_DIR="$2"; shift 2 ;;
        -h|--help)
            sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *) echo "install-cau-kernel: unknown flag: $1" >&2; exit 2 ;;
    esac
done

check_kernel_readiness() {
    local ok=0
    echo "== Linux BPF-LSM readiness check =="
    local kver
    kver=$(uname -r)
    echo "  kernel       : $kver"
    local arch
    arch=$(uname -m)
    echo "  arch         : $arch"
    if [ "$arch" != "x86_64" ]; then
        echo "  [WARN] prebuilt cau-kernel v${VERSION} release ships linux-amd64; build from source on $arch"
    fi

    if [ -f /sys/kernel/btf/vmlinux ]; then
        echo "  BTF          : present (/sys/kernel/btf/vmlinux)"
    else
        echo "  BTF          : MISSING (requires Linux >= 5.7 with CONFIG_DEBUG_INFO_BTF=y)"
        ok=1
    fi

    local lsms=""
    if [ -r /sys/kernel/security/lsm ]; then
        lsms=$(cat /sys/kernel/security/lsm)
        echo "  active LSMs  : $lsms"
        case ",$lsms," in
            *,bpf,*) echo "  BPF-LSM      : enabled" ;;
            *)
                echo "  BPF-LSM      : INACTIVE"
                echo "  [HINT] add lsm=${lsms},bpf to GRUB_CMDLINE_LINUX, run update-grub, and reboot"
                ok=1
                ;;
        esac
    else
        echo "  active LSMs  : unreadable (/sys/kernel/security/lsm absent)"
        ok=1
    fi

    if bpffs_is_mounted; then
        echo "  bpffs        : mounted (/sys/fs/bpf)"
    else
        echo "  bpffs        : NOT MOUNTED (mount -t bpf bpffs /sys/fs/bpf)"
        ok=1
    fi

    check_ftrace_config "$kver" || ok=1
    return "$ok"
}

check_ftrace_config() {
    local kver="$1"
    local cfg_src=""
    local cfg_data=""
    if [ -r "/boot/config-${kver}" ]; then
        cfg_src="/boot/config-${kver}"
        cfg_data=$(cat -- "$cfg_src")
    elif [ -r /proc/config.gz ] && command -v gzip >/dev/null 2>&1; then
        cfg_src="/proc/config.gz"
        if ! cfg_data=$(gzip -dc /proc/config.gz); then
            echo "  ftrace       : unknown (failed to decompress /proc/config.gz)"
            return 0
        fi
    fi
    if [ -z "$cfg_data" ]; then
        echo "  ftrace       : unknown (no readable kernel config)"
        return 0
    fi
    if printf '%s\n' "$cfg_data" | grep -qx '# CONFIG_FUNCTION_TRACER is not set'; then
        echo "  ftrace       : DISABLED (# CONFIG_FUNCTION_TRACER is not set in ${cfg_src})"
        echo "  [HINT] x86_64 BPF-LSM trampolines require CONFIG_FUNCTION_TRACER=y (e.g. Alpine linux-virt disables it; use a kernel built with function tracing)"
        return 1
    fi
    if printf '%s\n' "$cfg_data" | grep -qx '# CONFIG_DYNAMIC_FTRACE is not set'; then
        echo "  ftrace       : DISABLED (# CONFIG_DYNAMIC_FTRACE is not set in ${cfg_src})"
        echo "  [HINT] x86_64 BPF-LSM trampolines require CONFIG_DYNAMIC_FTRACE=y"
        return 1
    fi
    if printf '%s\n' "$cfg_data" | grep -qx 'CONFIG_FUNCTION_TRACER=y'; then
        echo "  ftrace       : enabled (${cfg_src})"
    else
        echo "  ftrace       : unknown (CONFIG_FUNCTION_TRACER absent in ${cfg_src})"
    fi
    return 0
}

bpffs_is_mounted() {
    if command -v findmnt >/dev/null 2>&1; then
        findmnt -n -t bpf --mountpoint /sys/fs/bpf >/dev/null 2>&1
        return $?
    fi
    if command -v mountpoint >/dev/null 2>&1; then
        mountpoint -q /sys/fs/bpf >/dev/null 2>&1
        return $?
    fi
    [ -r /proc/self/mountinfo ] || return 1
    awk '$5 == "/sys/fs/bpf" && $0 ~ / - bpf / { found=1 } END { exit !found }' /proc/self/mountinfo
}

if [ "$CHECK_ONLY" -eq 1 ]; then
    check_kernel_readiness
    exit $?
fi

HOST_ARCH=$(uname -m)
if [ "$HOST_ARCH" != "x86_64" ] && [ "$ALLOW_ARCH_MISMATCH" -ne 1 ]; then
    echo "install-cau-kernel: refusing to install linux-amd64 prebuilt binary on ${HOST_ARCH}; build cau-kernel from source for ${HOST_ARCH} (or pass --allow-arch-mismatch only for staging)" >&2
    exit 1
fi

check_kernel_readiness || echo "[WARN] continuing installation; BPF-LSM guards will activate once prerequisites are enabled"

if [ ! -f "$PIN_FILE" ]; then
    echo "install-cau-kernel: pinned checksum file missing: $PIN_FILE" >&2
    exit 1
fi

ASSETS=(
    "cau-kernel-${VERSION}-linux-amd64-ebpf"
    "lsm_fileopen.bpf.o"
    "lsm_guard.bpf.o"
    "lsm_killguard.bpf.o"
    "lsm_netshell.bpf.o"
)

STAGE=$(mktemp -d)
trap 'rm -rf -- "$STAGE"' EXIT

if [ -n "$FROM_DIR" ]; then
    echo "== Staging cau-kernel v${VERSION} from offline directory $FROM_DIR =="
    for a in "${ASSETS[@]}"; do
        if [ ! -f "$FROM_DIR/$a" ]; then
            echo "install-cau-kernel: missing offline asset: $FROM_DIR/$a" >&2
            exit 1
        fi
        cp -- "$FROM_DIR/$a" "$STAGE/$a"
    done
else
    echo "== Downloading cau-kernel v${VERSION} from ${BASE_URL} =="
    command -v curl >/dev/null || { echo "install-cau-kernel: curl is required" >&2; exit 1; }
    for a in "${ASSETS[@]}"; do
        curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 120 -o "$STAGE/$a" "${BASE_URL}/${a}"
    done
fi

echo "== Verifying pinned SHA-256 digests (fail-closed) =="
grep -E '^[0-9a-f]{64}  ' "$PIN_FILE" > "$STAGE/SHA256SUMS"
(cd "$STAGE" && sha256sum --strict --check SHA256SUMS)

if [ "$DRY_RUN" -eq 1 ]; then
    echo "== Dry run complete (all checksums verified; no host files modified) =="
    exit 0
fi

if [ "$(id -u)" -ne 0 ]; then
    echo "install-cau-kernel: root privileges are required to install into $PREFIX and $SYSTEMD_DIR" >&2
    exit 1
fi

echo "== Installing cau-kernel binary and CO-RE BPF-LSM objects =="
install -d -m 0755 "${PREFIX}/bin" "${PREFIX}/share/cau-kernel"
install -m 0755 "$STAGE/cau-kernel-${VERSION}-linux-amd64-ebpf" "${PREFIX}/bin/cau-kernel"
for obj in lsm_fileopen.bpf.o lsm_guard.bpf.o lsm_killguard.bpf.o lsm_netshell.bpf.o; do
    install -m 0644 "$STAGE/$obj" "${PREFIX}/share/cau-kernel/$obj"
done

echo "== Installing systemd units and cau-defend drop-in =="
install -d -m 0755 "${SYSTEMD_DIR}" "${SYSTEMD_DIR}/cau-defend.service.d"
sed "s|--mode audit|--mode ${GUARD_MODE}|g" \
    "${REPO_ROOT}/packaging/kernel/cau-kernel-guard.service" \
    > "${SYSTEMD_DIR}/cau-kernel-guard.service"
chmod 0644 "${SYSTEMD_DIR}/cau-kernel-guard.service"
install -m 0644 "${REPO_ROOT}/packaging/kernel/cau-kernel-fileguard.service" "${SYSTEMD_DIR}/cau-kernel-fileguard.service"
install -m 0644 "${REPO_ROOT}/packaging/kernel/10-cau-kernel-guard.conf" "${SYSTEMD_DIR}/cau-defend.service.d/10-cau-kernel-guard.conf"

if command -v systemctl >/dev/null && [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    systemctl enable --now cau-kernel-guard.service || echo "[WARN] cau-kernel-guard.service did not start; inspect journalctl -u cau-kernel-guard.service"
    if [ "$ENABLE_FILEGUARD" -eq 1 ]; then
        systemctl enable --now cau-kernel-fileguard.service || echo "[WARN] cau-kernel-fileguard.service did not start; inspect journalctl -u cau-kernel-fileguard.service"
    fi
    if systemctl is-active --quiet cau-defend.service; then
        systemctl restart cau-defend.service
    fi
fi

echo
echo "[+] cau-kernel v${VERSION} installed to ${PREFIX}/bin/cau-kernel and ${PREFIX}/share/cau-kernel/"
echo "[*] Pin the kernel guard into CAU's signed integrity baseline:"
echo "    sudo cau selftest --record --kernel-guard-bin ${PREFIX}/bin/cau-kernel --kernel-guard-dir ${PREFIX}/share/cau-kernel"
