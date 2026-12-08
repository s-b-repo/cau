# Installation

> Looking for the full end-to-end setup (configuration, services, anti-tamper, PQ-ICMP dashboard, and commercial console)? See the **[Complete Guide](Complete-Guide)** (mirrored in [`docs/GUIDE.md`](https://github.com/s-b-repo/cau/blob/main/docs/GUIDE.md)).

## From source

Requires Go 1.24 or newer (see `go.mod`), libyara 4.3 or newer with its
development headers, and a C compiler plus pkg-config for the cgo binding.

```sh
sudo apt-get install -y golang-go libyara-dev pkg-config build-essential   # Debian/Kali/Ubuntu
# Fedora: sudo dnf install golang yara-devel pkgconf-pkg-config gcc
# Arch:   sudo pacman -S --needed base-devel go yara pkgconf
# macOS:  brew install go yara pkg-config

git clone https://github.com/s-b-repo/cau.git
cd cau
make build            # produces ./cau
./cau version
```

If Go or `libyara` live under `~/.local`, run `source scripts/dev-env.sh` before `make build`.

The signature database, YARA rules and fuzzy database are discovered in order:
`--db` / `--rules` / `--fuzzy-db` flags, `CAU_SIGNATURES` / `CAU_RULES` /
`CAU_FUZZY` env vars, next to the binary, `<prefix>/share/cau`,
`/usr/local/share/cau`, `/usr/share/cau`, or the working directory.

## Linux packages & install targets

`make install` puts `cau`, `cau-mcp`, the rules and signature databases, the man
pages and the shell completions under `PREFIX` (default `/usr/local`):

```sh
sudo make install                     # PREFIX=/usr/local
make install PREFIX=$HOME/.local      # no root needed
```

Distro packages are the fastest path — a Debian/Kali `.deb` or an Arch
`.pkg.tar.zst`, each built and smoke-tested by CI:

```sh
sudo apt install ./cau_<version>-1_amd64.deb   # Debian / Kali
cd packaging/arch && makepkg -si               # Arch (AUR once published)
```

They install the systemd units without enabling them, plus the `cau` service
account. To finish the install from a source tree:

```sh
sudo make install-systemd   # the cau-defend/scan/daemon/update units + sysusers/tmpfiles
sudo systemd-sysusers /usr/lib/sysusers.d/cau.conf
sudo make install-config    # /etc/cau/cau.conf (set quarantine-store = /var/lib/cau/quarantine!)
sudo make install-logrotate # /etc/logrotate.d/cau, for cau-defend's log
```

See [Running as a Service](Running-as-a-Service) and [Complete Guide §3](Complete-Guide#3-configuration-etccaucauconf--environment-variables) for `/etc/cau/cau.conf` setup.

## macOS, Windows & Android

- **macOS (Intel & Apple Silicon):** Verify signed `.pkg` (`pkgutil --check-signature <pkg>`) and install via `sudo installer -pkg <pkg> -target /` (or extract the release archive to `/Library/Application Support/CAU` and bootstrap `/Library/LaunchDaemons/org.cau.defend.plist`). Uninstall with `sudo "/Library/Application Support/CAU/uninstall.sh"`.
- **Windows (x64 & ARM64):** Verify signed `.msi` (`Get-AuthenticodeSignature <msi>`) and install via `msiexec.exe /i <msi>` (or extract the release ZIP to `C:\Program Files\CAU` keeping `rules\` and `signatures\` alongside `cau.exe` and register the `CauDefend` service; see [Complete Guide §2.3](Complete-Guide#23-macos-windows--android)).
- **Android (`arm64` / `amd64`):** Extract `cau-<version>-android-arm64.tar.gz` and run `./install-android.sh adb /data/local/tmp/cau` (recommended so `adb shell` sees beyond the app sandbox) or `./install-android.sh termux`.

## Commercial console (`cau-console` & `cau-agent`)

If you are deploying the optional commercial fleet console from the sibling `cau-console` repository, build it with `make build`, create the initial owner with `./cau-console --state /var/lib/cau-console --bootstrap --user operator`, and run `cau-console` on loopback behind a same-host TLS reverse proxy. See [Complete Guide §7](Complete-Guide#7-commercial-fleet-console--relay-cau-console--cau-agent).

## From a signed release

Releases are signed. **Verify before you run** — see
[Updates and Self-Verification](Updates-and-Self-Verification):

```sh
# download the release assets, including SHA256SUMS and SHA256SUMS.sig, then:
cau verify-self --from . --pubkey release-pubkey.hex --name cau-vX.Y.Z-linux-amd64
sha256sum --check --ignore-missing SHA256SUMS
```

A release that cannot verify itself against the signed `SHA256SUMS` should not be
trusted. The CI release job itself self-verifies before publishing, so a broken
or unsigned build never ships.
