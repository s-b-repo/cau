#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 3 ]]; then
    echo 'usage: sign-macos-installer.sh PAYLOAD VERSION OUTPUT' >&2
    exit 2
fi
: "${CAU_MAC_CERT_P12_B64:?missing macOS signing certificate}"
: "${CAU_MAC_CERT_PASSWORD:?missing macOS signing certificate password}"
: "${CAU_MAC_APP_IDENTITY:?missing Developer ID Application identity}"
: "${CAU_MAC_INSTALLER_IDENTITY:?missing Developer ID Installer identity}"
: "${CAU_MAC_NOTARY_KEY_B64:?missing notarization API key}"
: "${CAU_MAC_NOTARY_KEY_ID:?missing notarization key ID}"
: "${CAU_MAC_NOTARY_ISSUER:?missing notarization issuer ID}"

repo=$(cd "$(dirname "$0")/.." && pwd)
umask 077
work=$(mktemp -d)
keychain="$work/cau-release.keychain-db"
cleanup() {
    if [[ -e $keychain ]] && ! /usr/bin/security delete-keychain "$keychain"; then
        echo 'could not delete the temporary signing keychain' >&2
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT
password=$(/usr/bin/openssl rand -hex 32)
printf '%s' "$CAU_MAC_CERT_P12_B64" | /usr/bin/base64 -D > "$work/cert.p12"
printf '%s' "$CAU_MAC_NOTARY_KEY_B64" | /usr/bin/base64 -D > "$work/AuthKey.p8"
unset CAU_MAC_CERT_P12_B64 CAU_MAC_NOTARY_KEY_B64
/usr/bin/security create-keychain -p "$password" "$keychain"
/usr/bin/security set-keychain-settings -lut 21600 "$keychain"
/usr/bin/security unlock-keychain -p "$password" "$keychain"
/usr/bin/security import "$work/cert.p12" -k "$keychain" -P "$CAU_MAC_CERT_PASSWORD" \
    -T /usr/bin/codesign -T /usr/bin/productsign
/usr/bin/security set-key-partition-list -S apple-tool:,apple: -s -k "$password" "$keychain"
unset CAU_MAC_CERT_PASSWORD

mkdir "$work/payload"
cp -R "$1/." "$work/payload/"
for executable in cau cau-mcp; do
    /usr/bin/codesign --force --options runtime --timestamp --keychain "$keychain" \
        --sign "$CAU_MAC_APP_IDENTITY" "$work/payload/$executable"
    /usr/bin/codesign --verify --strict "$work/payload/$executable"
done
# Package directory permissions are set by pkgbuild's recommended ownership.
bash "$repo/scripts/build-macos-installer.sh" "$work/payload" "$2" "$work/unsigned.pkg"
/usr/bin/productsign --keychain "$keychain" --sign "$CAU_MAC_INSTALLER_IDENTITY" "$work/unsigned.pkg" "$3"
/usr/sbin/pkgutil --check-signature "$3"
/usr/bin/xcrun notarytool submit "$3" --key "$work/AuthKey.p8" \
    --key-id "$CAU_MAC_NOTARY_KEY_ID" --issuer "$CAU_MAC_NOTARY_ISSUER" --wait
/usr/bin/xcrun stapler staple "$3"
/usr/bin/xcrun stapler validate "$3"
