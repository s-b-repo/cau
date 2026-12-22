#!/usr/bin/env bash
# Automated, fail-closed first-time deployment for the CAU Zero-Trust
# Post-Quantum Management Dashboard (separate server: Cloudflare Tunnel, LAN, or Internet).
set -euo pipefail
umask 077

MODE="cloudflare"
HOSTNAME_FQDN=""
TUNNEL_ID=""
STATE_DIR="/etc/cau/dashboard"
BIN_PATH="/usr/local/bin/cau"
SVC_USER="cau-dash"
ADMIN1="admin"
ADMIN2=""
QUORUM="1"
CIDRS=""
CF_AUD=""
CF_REQUIRE=""
HTTP_ADDR=""
TRANSPORT=""
LISTEN_ADDR=""
START_SYSTEMD=1
FORCE=0

usage() {
    cat <<'EOF'
Usage: deploy-dashboard.sh [options]

Automated, hardened first-time deployment of the CAU Zero-Trust Post-Quantum
Management Dashboard on a dedicated server (Linux systemd).

Options:
  --mode <cloudflare|lan|internet>  Exposure profile (default: cloudflare)
  --hostname <fqdn-or-ip>           Dashboard FQDN (cloudflare) or server IP (lan/internet)
  --tunnel-id <uuid>                Cloudflare named Tunnel UUID (for --mode cloudflare)
  --state-dir <path>                State directory (default: /etc/cau/dashboard)
  --bin <path>                      Path to cau binary (default: /usr/local/bin/cau)
  --service-user <user>             Dedicated OS service user (default: cau-dash)
  --admin <username>                Primary Zero-Trust admin (default: admin)
  --admin2 <username>               Second distinct admin (required when --quorum 2)
  --quorum <1|2>                    Dual-control quorum for mass_quarantine/mass_allow (default: 1)
  --cidrs <cidr,...>                Optional allowed admin source IP CIDRs
  --cf-access-aud <aud>             Optional Cloudflare Access Application AUD tag
  --cf-require-access               Require Cf-Access-Jwt-Assertion in addition to Double-TOTP
  --http <addr>                     Override HTTP listen address
  --transport <none|icmp|icmp6|udp> Override packet carrier
  --listen <addr>                   Override carrier bind address
  --no-systemd                      Generate files only; do not install/start systemd units
  --force                           Overwrite existing keys/ACL (dangerous)
  -h, --help                        Show this help

Example (Cloudflare Tunnel + 2-Admin Dual-Control Quorum):
  sudo ./packaging/deploy/deploy-dashboard.sh \
    --mode cloudflare \
    --hostname cau-dash.example.com \
    --tunnel-id 11111111-2222-3333-4444-555555555555 \
    --admin alice --admin2 bob --quorum 2
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --mode) MODE="$2"; shift 2 ;;
        --hostname) HOSTNAME_FQDN="$2"; shift 2 ;;
        --tunnel-id) TUNNEL_ID="$2"; shift 2 ;;
        --state-dir) STATE_DIR="$2"; shift 2 ;;
        --bin) BIN_PATH="$2"; shift 2 ;;
        --service-user) SVC_USER="$2"; shift 2 ;;
        --admin) ADMIN1="$2"; shift 2 ;;
        --admin2) ADMIN2="$2"; shift 2 ;;
        --quorum) QUORUM="$2"; shift 2 ;;
        --cidrs) CIDRS="$2"; shift 2 ;;
        --cf-access-aud) CF_AUD="$2"; shift 2 ;;
        --cf-require-access) CF_REQUIRE="--cf-require-access"; shift ;;
        --http) HTTP_ADDR="$2"; shift 2 ;;
        --transport) TRANSPORT="$2"; shift 2 ;;
        --listen) LISTEN_ADDR="$2"; shift 2 ;;
        --no-systemd) START_SYSTEMD=0; shift ;;
        --force) FORCE=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "[ERROR] unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

if [[ ! -x "$BIN_PATH" ]]; then
    if [[ -x "./cau" ]]; then
        if [[ $EUID -eq 0 ]]; then
            echo "[*] Installing ./cau -> $BIN_PATH"
            install -m 0755 ./cau "$BIN_PATH"
        else
            BIN_PATH="$(pwd)/cau"
        fi
    else
        echo "[ERROR] cau binary not found at $BIN_PATH or ./cau; build with 'make build' first." >&2
        exit 1
    fi
fi

if [[ "$START_SYSTEMD" -eq 1 && $EUID -ne 0 ]]; then
    echo "[ERROR] Installing systemd services requires root (use sudo, or pass --no-systemd for local staging)." >&2
    exit 1
fi

# 1. Create dedicated unprivileged system user when installing systemd services.
if [[ "$START_SYSTEMD" -eq 1 ]]; then
    if ! id -u "$SVC_USER" >/dev/null 2>&1; then
        echo "[*] Creating dedicated system user '$SVC_USER'"
        if command -v useradd >/dev/null; then
            useradd --system --no-create-home --shell /usr/sbin/nologin "$SVC_USER"
        else
            adduser --system --no-create-home --disabled-login "$SVC_USER"
        fi
    fi
fi

# 2. Run fail-closed first-time deployment via `cau pq-icmp deploy`.
DEPLOY_ARGS=(
    pq-icmp deploy
    --dir "$STATE_DIR"
    --mode "$MODE"
    --bin "$BIN_PATH"
    --service-user "$SVC_USER"
    --admin "$ADMIN1"
    --quorum "$QUORUM"
)
[[ -n "$HOSTNAME_FQDN" ]] && DEPLOY_ARGS+=(--hostname "$HOSTNAME_FQDN")
[[ -n "$TUNNEL_ID" ]]     && DEPLOY_ARGS+=(--tunnel-id "$TUNNEL_ID")
[[ -n "$ADMIN2" ]]        && DEPLOY_ARGS+=(--admin2 "$ADMIN2")
[[ -n "$CIDRS" ]]         && DEPLOY_ARGS+=(--cidrs "$CIDRS")
[[ -n "$CF_AUD" ]]        && DEPLOY_ARGS+=(--cf-access-aud "$CF_AUD")
[[ -n "$CF_REQUIRE" ]]    && DEPLOY_ARGS+=(--cf-require-access)
[[ -n "$HTTP_ADDR" ]]     && DEPLOY_ARGS+=(--http "$HTTP_ADDR")
[[ -n "$TRANSPORT" ]]     && DEPLOY_ARGS+=(--transport "$TRANSPORT")
[[ -n "$LISTEN_ADDR" ]]   && DEPLOY_ARGS+=(--listen "$LISTEN_ADDR")
[[ "$FORCE" -eq 1 ]]      && DEPLOY_ARGS+=(--force)

"$BIN_PATH" "${DEPLOY_ARGS[@]}"

# 3. Lock down ownership & permissions and install systemd units.
if [[ "$START_SYSTEMD" -eq 1 ]]; then
    chown -RP "$SVC_USER:$SVC_USER" "$STATE_DIR"
    chmod 0700 "$STATE_DIR" "$STATE_DIR/logs"
    chmod 0600 "$STATE_DIR/dashboard.key" "$STATE_DIR/acl.json" "$STATE_DIR/enrollment-uris.txt" "$STATE_DIR/deployment-manifest.json"
    chmod 0644 "$STATE_DIR/dashboard.pub"

    echo "[*] Installing hardened systemd service cau-dashboard.service"
    install -m 0644 "$STATE_DIR/systemd/cau-dashboard.service" /etc/systemd/system/cau-dashboard.service
    if [[ "$MODE" == "cloudflare" && -f "$STATE_DIR/systemd/cloudflared-cau.service" ]]; then
        install -m 0644 "$STATE_DIR/systemd/cloudflared-cau.service" /etc/systemd/system/cloudflared-cau.service
    fi
    systemctl daemon-reload
    systemctl enable --now cau-dashboard.service

    # 4. Post-deploy health check against public-key endpoint.
    CHECK_ADDR="${HTTP_ADDR:-127.0.0.1:8443}"
    CHECK_HOST="${CHECK_ADDR%:*}"
    CHECK_PORT="${CHECK_ADDR##*:}"
    if [[ "$CHECK_HOST" == "0.0.0.0" || "$CHECK_HOST" == "::" || "$CHECK_HOST" == "[::]" || -z "$CHECK_HOST" ]]; then
        CHECK_HOST="127.0.0.1"
    fi
    sleep 1
    if command -v curl >/dev/null 2>&1; then
        if curl -fsS --connect-timeout 5 --max-time 10 "http://${CHECK_HOST}:${CHECK_PORT}/api/v1/pubkey" | grep -q "cau-pqicmp-v1 public-key"; then
            echo "[OK] Post-deploy check passed: dashboard is serving its hybrid ML-KEM-1024+X25519 public key."
        else
            echo "[WARN] Dashboard started, but /api/v1/pubkey did not respond yet; inspect 'journalctl -u cau-dashboard.service'." >&2
        fi
    fi

    if [[ "$MODE" == "cloudflare" ]]; then
        echo ""
        echo "[*] Next step for Cloudflare Tunnel:"
        echo "    1. Authenticate cloudflared and place tunnel credentials JSON referenced in $STATE_DIR/cloudflared-cau.yml"
        echo "    2. Run: sudo systemctl enable --now cloudflared-cau.service"
        echo "       (Or for a dashboard-managed token: cloudflared tunnel run --token \"\$CLOUDFLARE_TUNNEL_TOKEN\")"
    fi
fi

echo ""
echo "[SECURITY] First-time Zero-Trust TOTP enrollment URIs were written to:"
echo "           $STATE_DIR/enrollment-uris.txt (mode 0600)"
echo "           Scan Layer 1 and Layer 2 onto TWO SEPARATE authenticator devices, verify login,"
echo "           then permanently delete the file: shred -u $STATE_DIR/enrollment-uris.txt"
echo ""
echo "[AGENTS]   Copy $STATE_DIR/agent-bundle/ (public key only) to remote devices and run deploy-agent.sh / deploy-agent.ps1."
