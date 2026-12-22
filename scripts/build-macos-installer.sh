#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 3 || ! $2 =~ ^[0-9]+\.[0-9]+\.[0-9]+([+-][0-9A-Za-z.+-]+)?$ ]]; then
    echo 'usage: build-macos-installer.sh PAYLOAD VERSION OUTPUT' >&2
    exit 2
fi
payload=$1
version=$2
output=$3
pkg_version=${version%%[+-]*}
repo=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
root="$work/root"
app="$root/Library/Application Support/CAU"
mkdir -p "$app/rules" "$app/signatures" "$app/quarantine" "$root/Library/LaunchDaemons" "$root/private/var/log/cau" "$root/private/etc/newsyslog.d" "$work/scripts"
chmod 0700 "$root/private/var/log/cau" "$app/quarantine"
for binary in cau cau-mcp; do
    dependencies=$(/usr/bin/otool -L "$payload/$binary" | tail -n +2 | awk '{print $1}')
    while IFS= read -r dependency; do
        case "$dependency" in
            /usr/lib/*|/System/Library/*) ;;
            *) echo "unexpected dependency for $binary: $dependency" >&2; exit 1 ;;
        esac
    done <<< "$dependencies"
    install -m 0755 "$payload/$binary" "$app/$binary"
done
arches=$(/usr/bin/lipo -archs "$payload/cau" | tr ' ' ',')
if [[ ! $arches =~ ^[a-z0-9_,]+$ ]]; then
    echo "unexpected target architecture(s) for cau payload: $arches" >&2
    exit 1
fi
if [[ ! $version =~ ^[0-9A-Za-z.+-]+$ || ! $pkg_version =~ ^[0-9.]+$ ]]; then
    echo "version contains unsupported XML/sed characters: $version" >&2
    exit 1
fi
install -m 0644 "$payload/LICENSE" "$app/"
install -m 0755 "$repo/packaging/macos/uninstall.sh" "$app/"
install -m 0644 "$repo/packaging/macos/cau.conf" "$app/cau.conf.default"
install -m 0644 "$repo/packaging/macos/newsyslog/cau.conf" "$root/private/etc/newsyslog.d/cau.conf"
install -m 0644 "$payload/rules/"*.yar "$app/rules/"
install -m 0644 "$payload/signatures/hashes.txt" "$payload/signatures/fuzzy.txt" "$app/signatures/"
if [[ -d $payload/completions ]]; then
    mkdir -p "$app/completions"
    install -m 0644 "$payload/completions/"* "$app/completions/"
fi
for job in org.cau.defend org.cau.peer-blocks; do
    /usr/bin/plutil -lint "$repo/packaging/macos/$job.plist"
done
install -m 0644 "$repo/packaging/macos/org.cau.defend.plist" "$root/Library/LaunchDaemons/"
install -m 0644 "$repo/packaging/macos/org.cau.peer-blocks.plist" "$app/"
for step in preinstall postinstall; do
    install -m 0755 "$repo/packaging/macos/scripts/$step" "$work/scripts/"
done
component_pkg="org.cau.edr-component.pkg"
/usr/bin/pkgbuild --root "$root" --scripts "$work/scripts" --ownership recommended \
    --identifier org.cau.edr --version "$pkg_version" --install-location / "$work/$component_pkg"
sed -e "s/@VERSION@/$version/g" \
    -e "s/@PKG_VERSION@/$pkg_version/g" \
    -e "s/@ARCHES@/$arches/g" \
    -e "s/@COMPONENT_PKG@/$component_pkg/g" \
    "$repo/packaging/macos/distribution.xml.in" > "$work/distribution.xml"
/usr/bin/productbuild --distribution "$work/distribution.xml" --package-path "$work" "$output"
test -s "$output"
