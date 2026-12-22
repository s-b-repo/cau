#!/usr/bin/env bash
# deploy-linux-stack.sh — unified Linux host deployer for CAU EDR + optional
# cau-kernel BPF-LSM guard + optional cau-console fleet relay (cau-agent).
#
# Usage:
#   sudo packaging/deploy/deploy-linux-stack.sh \
#     [--with-kernel] [--kernel-mode audit|deny] [--enable-fileguard] \
#     [--console-url https://console.example:8443 --agent-id ag-... --secret-file /etc/cau-console/agent.secret] \
#     [--dry-run]
set -euo pipefail

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "${SCRIPT_DIR}/../.." && pwd)

WITH_KERNEL=0
KERNEL_MODE="audit"
ENABLE_FILEGUARD=0
KERNEL_FROM_DIR=""
CONSOLE_URL=""
AGENT_ID=""
SECRET_FILE=""
DRY_RUN=0

while [ "$#" -gt 0 ]; do
    case "$1" in
        --with-kernel) WITH_KERNEL=1; shift ;;
        --kernel-mode) KERNEL_MODE="$2"; shift 2 ;;
        --enable-fileguard) ENABLE_FILEGUARD=1; shift ;;
        --kernel-from-dir) KERNEL_FROM_DIR="$2"; shift 2 ;;
        --console-url) CONSOLE_URL="$2"; shift 2 ;;
        --agent-id) AGENT_ID="$2"; shift 2 ;;
        --secret-file) SECRET_FILE="$2"; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help)
            sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *) echo "deploy-linux-stack: unknown flag: $1" >&2; exit 2 ;;
    esac
done

echo "== CAU Linux Stack Deployment =="
echo "  cau binary        : $(command -v cau || echo 'not installed yet')"
echo "  with cau-kernel   : ${WITH_KERNEL} (mode=${KERNEL_MODE}, fileguard=${ENABLE_FILEGUARD})"
echo "  console relay     : ${CONSOLE_URL:-standalone}"

if ! command -v cau >/dev/null; then
    echo "deploy-linux-stack: install cau first (.deb, .rpm, .pkg.tar.zst, or 'sudo make install')" >&2
    exit 1
fi

if [ "$WITH_KERNEL" -eq 1 ]; then
    kargs=("--mode" "$KERNEL_MODE")
    [ "$ENABLE_FILEGUARD" -eq 1 ] && kargs+=("--enable-fileguard")
    [ -n "$KERNEL_FROM_DIR" ] && kargs+=("--from-dir" "$KERNEL_FROM_DIR")
    [ "$DRY_RUN" -eq 1 ] && kargs+=("--dry-run")
    bash "${REPO_ROOT}/scripts/install-cau-kernel.sh" "${kargs[@]}"
fi

if [ "$DRY_RUN" -eq 1 ]; then
    echo "[+] dry-run complete; running read-only capability summary:"
    if ! cau capabilities; then
        echo "[WARN] cau capabilities reported unavailable plane(s)" >&2
    fi
    exit 0
fi

if [ "$(id -u)" -ne 0 ]; then
    echo "deploy-linux-stack: root privileges required" >&2
    exit 1
fi

if command -v systemctl >/dev/null && [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    systemctl enable --now cau-defend.service
fi

if [ -n "$CONSOLE_URL" ]; then
    if [ -z "$AGENT_ID" ] || [ -z "$SECRET_FILE" ]; then
        echo "deploy-linux-stack: --console-url requires --agent-id and --secret-file" >&2
        exit 2
    fi
    case "$CONSOLE_URL" in
        https://*) ;;
        http://127.0.0.1*|http://localhost*|http://\[::1\]*) ;;
        *)
            echo "deploy-linux-stack: --console-url must use https:// for non-loopback hosts" >&2
            exit 2
            ;;
    esac
    case "$CONSOLE_URL$AGENT_ID$SECRET_FILE" in
        *$'\n'*|*$'\r'*)
            echo "deploy-linux-stack: invalid control character in console arguments" >&2
            exit 2
            ;;
    esac
    if [ ! -f "$SECRET_FILE" ]; then
        echo "deploy-linux-stack: secret file not found: $SECRET_FILE" >&2
        exit 1
    fi
    if ! command -v cau-agent >/dev/null; then
        echo "deploy-linux-stack: cau-agent binary not found on PATH" >&2
        exit 1
    fi
    install -d -m 0750 /etc/cau-console /var/lib/cau-agent
    (
        umask 077
        {
            printf 'CAU_AGENT_CONSOLE=%s\n' "$CONSOLE_URL"
            printf 'CAU_AGENT_ID=%s\n' "$AGENT_ID"
            printf 'CAU_AGENT_SECRET_FILE=%s\n' "$SECRET_FILE"
        } > /etc/cau-console/agent.env.tmp
        mv -f /etc/cau-console/agent.env.tmp /etc/cau-console/agent.env
    )
    if command -v systemctl >/dev/null && { [ -f /etc/systemd/system/cau-agent.service ] || [ -f /usr/lib/systemd/system/cau-agent.service ] || [ -f /lib/systemd/system/cau-agent.service ]; }; then
        systemctl daemon-reload
        systemctl enable --now cau-agent.service
    fi
fi

echo "[+] Linux EDR/NDR/SDR/XDR stack deployed. Run 'cau honesty' and 'cau capabilities' to verify active planes."
