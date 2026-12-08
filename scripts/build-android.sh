#!/usr/bin/env bash
# Cross-build cau for Android with the NDK and a pinned, checksum-verified
# static libyara, then check what the binary links against.
#
#   ANDROID_NDK_HOME=/path/to/ndk scripts/build-android.sh arm64 android-out
#
# libyara is built without OpenSSL: the bundled rules import no module that
# needs it, and a custom rule that imports hash, or the signatures of pe, will
# not compile on this build. The dex and macho modules are enabled; dex reads
# Android bytecode.
set -euo pipefail

if [[ $# != 2 ]]; then
    echo 'usage: build-android.sh arm64|amd64 OUTDIR' >&2
    exit 2
fi
arch=$1
out=$2
: "${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME to an Android NDK}"
# Android 7.0, the oldest release Termux supports.
api=${ANDROID_API:-24}
case $arch in
    arm64) triple=aarch64-linux-android ;;
    amd64) triple=x86_64-linux-android ;;
    *)
        echo "unsupported Android architecture: $arch" >&2
        exit 2
        ;;
esac
toolchain="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
cc="$toolchain/$triple$api-clang"
if [[ ! -x $cc ]]; then
    echo "no NDK compiler at $cc" >&2
    exit 1
fi

yara_version=4.6.0
yara_sha256=61ab80084e3f83e1b73a95057058e2ae1db5f87f291e32654e191d410297f0e5
repo=$(pwd)
# A release passes its version; a development build names itself from git.
version=${CAU_VERSION:-$(git describe --tags --always --dirty || echo dev)}
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
prefix="$work/yara"

(
    cd "$work"
    curl --fail --location --retry 3 --silent --show-error \
        --output yara.tar.gz "https://github.com/VirusTotal/yara/archive/v$yara_version.tar.gz"
    printf '%s  %s\n' "$yara_sha256" yara.tar.gz | sha256sum --check --strict
    tar -xzf yara.tar.gz
    cd "yara-$yara_version"
    ./bootstrap.sh
    ./configure --host="$triple" --prefix="$prefix" --enable-static --disable-shared \
        --without-crypto --enable-dex --enable-macho \
        CC="$cc" AR="$toolchain/llvm-ar" RANLIB="$toolchain/llvm-ranlib" STRIP="$toolchain/llvm-strip"
    make -j"$(nproc)"
    make install
)
test -s "$prefix/lib/libyara.a"

mkdir -p "$out"
bin="$out/cau-$version-android-$arch"
mcp="$out/cau-mcp-$version-android-$arch"
# The pkg-config route would ask the build host's pkg-config about a library
# built for another system; the include and library paths are given directly.
CGO_ENABLED=1 GOOS=android GOARCH="$arch" CC="$cc" \
    CGO_CFLAGS="-O2 -I$prefix/include" CGO_LDFLAGS="-O2 -L$prefix/lib" \
    go build -mod=vendor -tags yara_no_pkg_config -trimpath -buildmode=pie \
    -ldflags "-s -w -X main.version=$version" -o "$bin" "$repo"
CGO_ENABLED=1 GOOS=android GOARCH="$arch" CC="$cc" \
    CGO_CFLAGS="-O2 -I$prefix/include" CGO_LDFLAGS="-O2 -L$prefix/lib" \
    go build -mod=vendor -tags yara_no_pkg_config -trimpath -buildmode=pie \
    -ldflags "-s -w -X main.version=$version" -o "$mcp" "$repo/cmd/cau-mcp"

# Both binaries must load with nothing but the platform's own libraries: a
# dependency on anything else would fail on the phone, not here.
for target_bin in "$bin" "$mcp"; do
    interp=$("$toolchain/llvm-readelf" --program-headers "$target_bin" | sed -n 's/.*Requesting program interpreter: \(.*\)]/\1/p')
    if [[ $interp != /system/bin/linker64 ]]; then
        echo "unexpected program interpreter for $target_bin: $interp" >&2
        exit 1
    fi
    needed=$("$toolchain/llvm-readelf" --dynamic "$target_bin" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p' | sort -u)
    for lib in $needed; do
        case $lib in
            libc.so | libm.so | libdl.so | liblog.so) ;;
            *)
                echo "the Android binary $target_bin needs $lib, which a phone does not provide" >&2
                exit 1
                ;;
        esac
    done
    echo "linked $target_bin against: $(echo $needed)"
done

cp -R "$repo/rules" "$out/rules"
mkdir -p "$out/signatures"
cp "$repo/signatures/hashes.txt" "$repo/signatures/fuzzy.txt" "$out/signatures/"
cp "$repo/packaging/android/install-android.sh" "$repo/packaging/android/cau.conf" "$out/"
chmod 755 "$out/install-android.sh"
(cd "$out" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
echo "built $bin and $mcp"
