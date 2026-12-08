#!/usr/bin/env bash
# Automated remote CAU agent deployment (Linux / macOS / Android Termux)
# Connects an endpoint to a separate Management Dashboard server over LAN IP,
# public Internet IP, or a Cloudflare Tunnel https:// hostname.
set -euo pipefail

TARGET=""
PUBKEY=""
PUBKEY_SHA256=""
TRANSPORT="https"
CHANNELS="4"
BIN_PATH="cau"
INSTALL_SYSTEMD=0
CONFIG_DIR="/etc/cau/agent"

usage() {
    cat <<'EOF'
Usage: deploy-agent.sh --target <ip-or-https-url> --pubkey <dashboard.pub> [options]

Options:
  --target <addr>            Dashboard IP/host (LAN/Internet) or Cloudflare Tunnel URL (https://dash.example.com)
  --pubkey <path>            Path to dashboard.pub from agent-bundle/
  --pubkey-sha256 <hex>      Optional pinned SHA-256 digest of dashboard.pub (fail-closed verification)
  --transport <t>            Carrier: icmp, icmp6, udp, or https (default: https)
  --channels <n>             Parallel 4-packet QUIC-FEC channels (default: 4)
  --bin <path>               Path to cau binary (default: cau)
  --install-systemd          Install and enable cau-pq-agent.service (Linux root)
  -h, --help                 Show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --target) TARGET="$2"; shift 2 ;;
        --pubkey) PUBKEY="$2"; shift 2 ;;
        --pubkey-sha256) PUBKEY_SHA256="$2"; shift 2 ;;
        --transport) TRANSPORT="$2"; shift 2 ;;
        --channels) CHANNELS="$2"; shift 2 ;;
        --bin) BIN_PATH="$2"; shift 2 ;;
        --install-systemd) INSTALL_SYSTEMD=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "[ERROR] unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

if [[ -z "$TARGET" || -z "$PUBKEY" ]]; then
    echo "[ERROR] --target and --pubkey are required." >&2
    usage >&2
    exit 2
fi
if [[ ! -f "$PUBKEY" ]]; then
    echo "[ERROR] public key file not found: $PUBKEY" >&2
    exit 1
fi

# Verify pinned SHA-256 fingerprint of dashboard.pub before trusting it.
if [[ -n "$PUBKEY_SHA256" ]]; then
    if command -v sha256sum >/dev/null; then
        ACTUAL="$(sha256sum "$PUBKEY" | awk '{print $1}')"
    else
        ACTUAL="$(shasum -a 256 "$PUBKEY" | awk '{print $1}')"
    fi
    if [[ "$ACTUAL" != "$PUBKEY_SHA256" ]]; then
        echo "[ERROR] dashboard.pub SHA-256 mismatch! expected=$PUBKEY_SHA256 got=$ACTUAL" >&2
        exit 1
    fi
    echo "[OK] Verified dashboard.pub SHA-256 fingerprint ($ACTUAL)"
fi

# Send one quantum-encrypted QUIC-FEC smoke-test alert to verify connectivity.
echo "[*] Sending 4-packet QUIC-FEC quantum-encrypted smoke alert -> $TARGET ($TRANSPORT, $CHANNELS channels)..."
"$BIN_PATH" pq-icmp send \
    --target "$TARGET" \
    --pubkey "$PUBKEY" \
    --transport "$TRANSPORT" \
    --channels "$CHANNELS" \
    --message "{\"event\":\"agent.onboard\",\"host\":\"$(hostname)\",\"os\":\"$(uname -s)\",\"transport\":\"$TRANSPORT\"}"

if [[ "$INSTALL_SYSTEMD" -eq 1 ]]; then
    if [[ $EUID -ne 0 ]]; then
        echo "[ERROR] --install-systemd requires root." >&2
        exit 1
    fi
    install -d -m 0755 "$CONFIG_DIR"
    install -m 0644 "$PUBKEY" "$CONFIG_DIR/dashboard.pub"
    RESOLVED_BIN="$(command -v "$BIN_PATH" || echo "$BIN_PATH")"
    cat > /etc/systemd/system/cau-pq-agent.service <<EOF
[Unit]
Description=CAU EDR Agent (Post-Quantum Multi-Channel Forwarding)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${RESOLVED_BIN} defend --pq-icmp-target ${TARGET} --pq-icmp-pubkey ${CONFIG_DIR}/dashboard.pub --pq-icmp-transport ${TRANSPORT} --pq-icmp-channels ${CHANNELS}
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable --now cau-pq-agent.service
    echo "[OK] Installed and started cau-pq-agent.service"
else
    echo "[OK] Connectivity verified. Run agent with:"
    echo "     $BIN_PATH defend --pq-icmp-target $TARGET --pq-icmp-pubkey $PUBKEY --pq-icmp-transport $TRANSPORT --pq-icmp-channels $CHANNELS"
fi
