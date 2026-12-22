#!/usr/bin/env bash
# Sign the staged public assets and verify them before the publisher runs.
set -euo pipefail

if [[ $# -ne 2 || ! $1 =~ ^[0-9A-Za-z.+-]+$ || ! -d $2 ]]; then
    echo "usage: sign-release.sh VERSION DIST" >&2
    exit 2
fi
if [[ -z ${CAU_RELEASE_SIGNING_KEY:-} || -z ${CAU_RELEASE_PUBLIC_KEY:-} ]]; then
    echo "release signing requires the signing key and its trusted public key" >&2
    exit 1
fi

version=$1
dist=$2
engine="$dist/cau-$version-linux-amd64"

required=("cau-$version.tar.gz")
targets=(darwin-amd64.tar.gz darwin-arm64.tar.gz windows-amd64.zip windows-arm64.zip
    android-arm64 android-arm64.tar.gz android-amd64 android-amd64.tar.gz)
# Code-signed installers ship only once their certificates are configured
# (CAU_DESKTOP_INSTALLERS=enabled). Without them none is built, and one that
# was staged anyway is refused rather than published under this signature.
installers=(darwin-amd64.pkg darwin-arm64.pkg windows-amd64.msi windows-arm64.msi)
case ${CAU_DESKTOP_INSTALLERS:-} in
    enabled) targets+=("${installers[@]}") ;;
    "")
        for target in "${installers[@]}"; do
            if [[ -e $dist/cau-$version-$target || -L $dist/cau-$version-$target ]]; then
                printf 'installer staged while desktop installers are disabled: %s\n' "cau-$version-$target" >&2
                exit 1
            fi
        done
        ;;
    *)
        echo 'CAU_DESKTOP_INSTALLERS must be "enabled" or unset' >&2
        exit 1
        ;;
esac
for target in "${targets[@]}"; do
    required+=("cau-$version-$target")
done
for tool in cau cau-mcp; do
    binary="$tool-$version-linux-amd64"
    required+=("$binary" "$binary.tar.gz" "$binary.cdx.json")
done
for name in "${required[@]}"; do
    if [[ ! -f $dist/$name || ! -s $dist/$name || -L $dist/$name ]]; then
        printf 'required release asset missing or invalid: %s\n' "$name" >&2
        exit 1
    fi
done
shopt -s dotglob nullglob
for asset in "$dist"/*; do
    name=${asset##*/}
    if [[ ! $name =~ ^[0-9A-Za-z][0-9A-Za-z._+-]*$ || ! -f $asset || -L $asset ||
          $name == SHA256SUMS* || $name == release-pubkey.hex ]]; then
        printf 'unexpected staged release input: %q\n' "$name" >&2
        exit 1
    fi
done

umask 077
keyfile=$(mktemp)
trusted_tmp=
trap '[ -e "$keyfile" ] && { shred -u -- "$keyfile" || rm -f -- "$keyfile"; }; [ -n "$trusted_tmp" ] && rm -rf -- "$trusted_tmp"' EXIT
printf '%s' "$CAU_RELEASE_SIGNING_KEY" > "$keyfile"
unset CAU_RELEASE_SIGNING_KEY
chmod 0755 "$engine" "$dist/cau-mcp-$version-linux-amd64"

# Trusted engine: the steps that create and verify the signed material
# (bundle, selftest record, checksums, verify-self) must not run under the
# staged dist binary — that binary is itself release output about to be
# authenticated, so trusting it to authenticate itself is circular. Prefer
# an operator-pinned CAU_TRUSTED_ENGINE (verified executable, never a
# symlink); otherwise build the engine from this source checkout (plain
# `go build` from the repository root, script-relative) and fail loudly if
# that build fails. The staged binary is still exactly what gets signed
# and published.
if [[ -n ${CAU_TRUSTED_ENGINE:-} ]]; then
    if [[ ! -f $CAU_TRUSTED_ENGINE || -L $CAU_TRUSTED_ENGINE || ! -x $CAU_TRUSTED_ENGINE ]]; then
        printf 'CAU_TRUSTED_ENGINE is not an executable file: %q\n' "$CAU_TRUSTED_ENGINE" >&2
        exit 1
    fi
    trusted_engine=$CAU_TRUSTED_ENGINE
else
    script_dir=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
    repo_root=$(dirname -- "$script_dir")
    trusted_tmp=$(mktemp -d)
    trusted_engine="$trusted_tmp/cau-$version-linux-amd64"
    # Build with the exact same release recipe (VERSION, CONTENT_DIGEST,
    # PINNED_UPDATE_KEY, -trimpath, -buildmode=pie) so the trusted engine's
    # digest matches the staged release binary for selftest recording and verify-self.
    if [[ -n ${CAU_UPDATE_PUBKEY_HEX:-} && ! ${CAU_UPDATE_PUBKEY_HEX} =~ ^[0-9a-fA-F]{64}$ ]]; then
        echo "CAU_UPDATE_PUBKEY_HEX must be empty or a 64-char hex Ed25519 public key" >&2
        exit 1
    fi
    if ! make -C "$repo_root" build VERSION="$version" BINARY="$trusted_engine" PINNED_UPDATE_KEY="${CAU_UPDATE_PUBKEY_HEX:-}"; then
        echo "building the trusted engine from $repo_root failed; refusing to sign with the staged binary" >&2
        exit 1
    fi
fi

"$trusted_engine" bundle update --db signatures/hashes.txt --sign-key "$keyfile" \
    --out "$dist" --db-version "$version" --min-engine "$version"
"$trusted_engine" selftest --record --sign-key "$keyfile" --manifest "$dist/integrity.json"
printf '%s\n' "$CAU_RELEASE_PUBLIC_KEY" > "$dist/release-pubkey.hex"
"$trusted_engine" bundle checksums --sign-key "$keyfile" --out "$dist" "$dist"/*
# Shred the signing key before running post-sign verification so no staged
# artifact can ever read it.
shred -u -- "$keyfile" || rm -f -- "$keyfile"
if cmp -s "$trusted_engine" "$engine"; then
    "$trusted_engine" verify-self --from "$dist" --pubkey "$dist/release-pubkey.hex" \
        --name "cau-$version-linux-amd64"
else
    "$engine" verify-self --from "$dist" --pubkey "$dist/release-pubkey.hex"
fi
(
    cd "$dist"
    sha256sum --strict --check SHA256SUMS
)
