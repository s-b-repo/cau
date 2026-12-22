#!/usr/bin/env bash
# Combine tested macOS arm64 and x86_64 payloads into a universal (fat) payload
# directory ready for scripts/build-macos-installer.sh or sign-macos-installer.sh.
# Must be run on macOS (uses /usr/bin/lipo).
set -euo pipefail

if [[ $# != 3 ]]; then
    echo 'usage: build-macos-universal.sh ARM64_PAYLOAD AMD64_PAYLOAD OUTPUT_PAYLOAD' >&2
    exit 2
fi
arm64_dir=$1
amd64_dir=$2
out_dir=$3

for binary in cau cau-mcp; do
    if [[ ! -f "$arm64_dir/$binary" || ! -f "$amd64_dir/$binary" ]]; then
        echo "missing $binary in one or both architecture payloads" >&2
        exit 1
    fi
done

mkdir -p "$out_dir/rules" "$out_dir/signatures"
cp -R "$arm64_dir/rules/." "$out_dir/rules/"
cp -R "$arm64_dir/signatures/." "$out_dir/signatures/"
cp "$arm64_dir/LICENSE" "$out_dir/LICENSE"
if [[ -d "$arm64_dir/completions" ]]; then
    mkdir -p "$out_dir/completions"
    cp -R "$arm64_dir/completions/." "$out_dir/completions/"
fi

for binary in cau cau-mcp; do
    /usr/bin/lipo -create -output "$out_dir/$binary" "$arm64_dir/$binary" "$amd64_dir/$binary"
    chmod 0755 "$out_dir/$binary"
    arches=$(/usr/bin/lipo -archs "$out_dir/$binary")
    case "$arches" in
        *"arm64"*"x86_64"*|*"x86_64"*"arm64"*) ;;
        *) echo "unexpected universal architectures for $binary: $arches" >&2; exit 1 ;;
    esac
done
echo "Built universal macOS payload in $out_dir (arm64 + x86_64)"
