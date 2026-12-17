#!/usr/bin/env sh
# Install a per-device CAU Android release bundle either over ADB (from a
# workstation) or directly inside Termux on the Android device.
#
# Usage (from workstation with adb):
#   ./install-android.sh adb [/data/local/tmp/cau]
#
# Usage (on-device in Termux):
#   ./install-android.sh termux
set -eu

mode=${1:-}
dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

usage() {
    cat >&2 <<'EOF'
usage: install-android.sh adb [remote-dir]
       install-android.sh termux
EOF
    exit 2
}

find_bin() {
    name=$1
    if [ -f "$dir/$name" ]; then
        printf '%s\n' "$dir/$name"
        return 0
    fi
    for cand in "$dir/$name"-*-android-*; do
        if [ -f "$cand" ]; then
            printf '%s\n' "$cand"
            return 0
        fi
    done
    echo "missing $name binary in $dir" >&2
    exit 1
}

verify_checksums() {
    # Fail closed, never silent-skip: an install that cannot verify its
    # checksums must not proceed. (Previously a missing sha256sum or a
    # missing SHA256SUMS quietly skipped verification and installed anyway.)
    if ! command -v sha256sum >/dev/null 2>&1; then
        echo "error: sha256sum not found; refusing to install unverified binaries" >&2
        exit 1
    fi
    if [ ! -f "$dir/SHA256SUMS" ]; then
        echo "error: $dir/SHA256SUMS not found; refusing to install unverified binaries" >&2
        exit 1
    fi
    (cd "$dir" && sha256sum -c SHA256SUMS) || {
        echo "error: SHA256SUMS verification failed; refusing to install" >&2
        exit 1
    }
}

cau_bin=$(find_bin cau)
mcp_bin=$(find_bin cau-mcp)

case "$mode" in
    adb)
        remote=${2:-/data/local/tmp/cau}
        verify_checksums
        adb shell "mkdir -p '$remote/rules' '$remote/signatures' '$remote/quarantine'"
        adb push "$cau_bin" "$remote/cau"
        adb push "$mcp_bin" "$remote/cau-mcp"
        adb push "$dir/rules/." "$remote/rules/"
        adb push "$dir/signatures/." "$remote/signatures/"
        if [ -f "$dir/cau.conf" ]; then
            adb push "$dir/cau.conf" "$remote/cau.conf"
            adb shell "chmod 644 '$remote/cau.conf'"
        fi
        adb shell "chmod 755 '$remote/cau' '$remote/cau-mcp'"
        echo "Installed CAU to $remote on device."
        echo "Run: adb shell '$remote/cau capabilities'"
        ;;
    termux)
        if [ -z "${PREFIX:-}" ]; then
            echo "PREFIX is not set; run this mode inside Termux" >&2
            exit 1
        fi
        verify_checksums
        mkdir -p "$PREFIX/bin" "$PREFIX/share/cau/rules" "$PREFIX/share/cau/signatures"
        cp "$cau_bin" "$PREFIX/bin/cau"
        cp "$mcp_bin" "$PREFIX/bin/cau-mcp"
        chmod 755 "$PREFIX/bin/cau" "$PREFIX/bin/cau-mcp"
        cp "$dir"/rules/*.yar "$PREFIX/share/cau/rules/"
        cp "$dir/signatures/hashes.txt" "$dir/signatures/fuzzy.txt" "$PREFIX/share/cau/signatures/"
        echo "Installed CAU into Termux ($PREFIX/bin/cau)."
        echo "Run: cau capabilities"
        ;;
    *)
        usage
        ;;
esac
