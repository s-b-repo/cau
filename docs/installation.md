# Installation

## Requirements

| Dependency | Version | Why |
|---|---|---|
| Go | 1.24 or newer | the engine is a single Go module |
| libyara with headers | 4.3 or newer | YARA runs in-process through [go-yara](https://github.com/hillu/go-yara); the `yara` binary is not needed |
| pkg-config | any | go-yara locates libyara through it |
| a C compiler | any | cgo, for the libyara binding |

Native CI builds the engine on Linux, Intel and Apple Silicon macOS, and
Windows x64 and ARM64. Windows uses the UCRT64 MinGW toolchain on x64 and
CLANGARM64 on ARM64. The desktop release binaries link libyara and its crypto
dependency statically. A local macOS source build can use Homebrew libyara.

```sh
# Debian / Ubuntu / Kali
sudo apt install golang-go libyara-dev pkg-config build-essential
# Fedora
sudo dnf install golang yara-devel pkgconf-pkg-config gcc
# Arch Linux
sudo pacman -S --needed base-devel go yara pkgconf
# macOS
brew install go yara pkg-config
```

## Desktop installers

Signed `.pkg` and `.msi` installers are published only once the release has an
Apple Developer ID and a Windows code-signing certificate (the
`CAU_DESKTOP_INSTALLERS` repository variable); until then a release carries the
desktop release archives below, which the signed `SHA256SUMS` covers, and no
installer at all, never an unsigned one.

The desktop release workflow builds a macOS PKG for Intel or Apple Silicon
and a Windows MSI for x64 or ARM64. Both install a report-only service and
the matching rules and signatures. Upgrades restart the service and retain
existing logs.
Verify the installer and the signed release checksum before installing.

On macOS, run `pkgutil --check-signature` on the PKG, then open it in Installer
or run `sudo installer -pkg <package.pkg> -target /`. The binaries, default
configuration (`cau.conf.default` copied to `cau.conf` if absent), quarantine
vault directory, and bundled resources go in `/Library/Application Support/CAU`.
The launchd job is `org.cau.defend`, log rotation config goes to
`/etc/newsyslog.d/cau.conf`, and logs are in `/private/var/log/cau`. Grant
**Full Disk Access** to `/Library/Application Support/CAU/cau` (via System
Settings or MDM using the template at
`packaging/macos/mdm/org.cau.fda-pppc.mobileconfig`) so `cau persist` and
`cau defend` can inspect `/var/at/tabs`, user `Downloads`, and TCC databases;
without FDA, unreadable paths are reported as incomplete.

Note on macOS platform boundaries: real-time watching uses **FSEvents**
(asynchronous post-event notification, not inline `EndpointSecurity` blocking),
and `cau notify` requires a readable log path inside the logged-in GUI user
session (the default `/private/var/log/cau/incidents.jsonl` is root-only
`0700`/`0600`). Full `EndpointSecurity` and `NetworkExtension` system
extensions require separate Apple-approved entitlements on the roadmap.

```sh
sudo "/Library/Application Support/CAU/uninstall.sh"
```

The uninstaller removes the installed service, package files, and
`/etc/newsyslog.d/cau.conf` while retaining logs (`/private/var/log/cau`),
`cau.conf`, and any quarantine vault. If you enabled the firewall broker,
remove the CAU anchor from the site's PF configuration after uninstalling.

On Windows, verify the MSI with `Get-AuthenticodeSignature`, then open it or
run `msiexec.exe /i <package.msi>` from an elevated prompt. The `CauDefend`
service uses `C:\Program Files\CAU` and writes logs to its `Logs` directory.
Remove the service and binaries through Installed Apps or `msiexec.exe /x`.

## Desktop release archives

Extract the archive for your architecture and keep `rules` and `signatures`
beside the two executables. The desktop release binaries include libyara.

```sh
./cau version
./cau capabilities
./cau scan --file ./example.txt
```

On Windows, use `.\cau.exe` followed by the same arguments. See
`cau capabilities` for the providers available on the current system.
Release archives are covered by the signed release checksum manifest.

### Run the desktop agent as a service

On macOS, install the extracted files in a root-owned
`/Library/Application Support/CAU` directory. Place `org.cau.defend.plist` in
`/Library/LaunchDaemons` with owner `root:wheel` and mode `0644`.
Create a root-owned `/var/log/cau` directory with mode `0700`.

```sh
sudo launchctl bootstrap system /Library/LaunchDaemons/org.cau.defend.plist
sudo launchctl print system/org.cau.defend
sudo launchctl bootout system/org.cau.defend
```

On Windows, extract into an administrator-writable-only directory such as
`C:\Program Files\CAU`. Create a log directory writable by the service
account and administrators. From elevated PowerShell, register the service
with absolute paths to the executable and the log directory.

```powershell
$binary = 'C:\Program Files\CAU\cau.exe'
$logs = 'C:\Program Files\CAU\Logs'
New-Item -Force -ItemType Directory -Path $logs
$command = '"' + $binary + '" --windows-service "' + $logs + '" --report-only'
New-Service -Name CauDefend -BinaryPathName $command -StartupType Automatic
Start-Service -Name CauDefend
Get-Service -Name CauDefend
Stop-Service -Name CauDefend
```

Both examples run in report-only mode and write incidents to
`incidents.jsonl` and diagnostics to `defend.log`. Service defaults watch
paths for the service account and shared startup locations. Use repeatable
`--watch` arguments to monitor other directories. Stop the service before
replacing its files, keep the rules and signatures alongside the executables,
then start it again. Retain or rotate logs according to the host's policy.

On Windows, enabling `--netblock` in an active service starts a temporary
Windows Filtering Platform session. macOS uses an [opt-in PF
service](network.md#macos-pf). On Windows, enabling `--netblock` in an active service starts a temporary
Windows Filtering Platform session, `--respond stop` freezes confirmed processes
with `NtSuspendProcess`, `--respond kill` terminates them with verified identity,
`cau notify` shows native Windows Toast alerts, and `cau hwid` reads WMI.
On macOS, `--respond stop` freezes confirmed processes (`task_suspend` with a
verified `SIGSTOP` fallback) and `--respond kill` terminates them (`task_terminate`
with a verified `SIGKILL` fallback when `task_for_pid` is denied under SIP or
Hardened Runtime). `cau notify` shows native macOS Notification Center alerts
(via positional `osascript` arguments in the GUI user session), and `cau hwid`
reads IORegistry. Remove the report-only flag from the service definition and
`cau.conf` to enable response.

## Android

The `android` and `release` GitHub Actions workflows build per-device Android
releases for phones (`arm64`) and x86_64 emulators (`amd64`), shipping `cau`,
`cau-mcp`, `rules/`, `signatures/`, `cau.conf`, `install-android.sh`, and a
`SHA256SUMS` manifest (and covered by the release's signed `SHA256SUMS` on
tagged releases).

`adb shell` sees what an app sandbox cannot, so install and run from there (or
install into Termux on-device with `./install-android.sh termux`):

```sh
tar -xzf cau-<version>-android-arm64.tar.gz -C cau-android && cd cau-android
./install-android.sh adb /data/local/tmp/cau
adb shell '/data/local/tmp/cau/cau capabilities'
adb shell '/data/local/tmp/cau/cau persist'
adb shell '/data/local/tmp/cau/cau ps'
adb shell '/data/local/tmp/cau/cau net'
adb shell '/data/local/tmp/cau/cau posture'
adb shell '/data/local/tmp/cau/cau patches'
adb shell '/data/local/tmp/cau/cau inventory'
adb shell '/data/local/tmp/cau/cau hwid'
adb shell '/data/local/tmp/cau/cau scan --rules /data/local/tmp/cau/rules /sdcard/Download'
```

In Termux the same binaries run from `$PREFIX/bin`, but Android hides other
apps' processes, sockets, and settings from an app sandbox: `cau ps` and
`cau net` are marked partial, and `cau persist` / `cau inventory` report what
was refused as incomplete rather than clean. `cau defend` watches Android drop
zones (`/data/local/tmp`, `/sdcard/Download`, `/sdcard/Documents`) via kernel
inotify, `cau net --respond block` uses `nftables`/`iptables` when rooted, and
`cau notify` delivers alerts via `cmd notification` (adb shell/root) or
Termux:API (`termux-notification`). libyara is built without OpenSSL, so a
custom rule importing `hash`, or the signatures of `pe`, does not compile on
this build. To build locally: `ANDROID_NDK_HOME=<ndk> make build-android
ANDROID_ARCH=arm64`.

## Build from source

```sh
git clone https://github.com/s-b-repo/cau.git cau
cd cau
make build          # -> ./cau
./cau version
```

`make build` stamps the version from `git describe`. The plain `go build .`
also works and produces a binary that reports `0.1.0-dev`.

### User-local toolchain

If Go or libyara are installed under your home directory rather than
system-wide, `scripts/dev-env.sh` exports `PATH`, `PKG_CONFIG_PATH`,
`LD_LIBRARY_PATH` and `CGO_ENABLED=1` for a layout of `~/.local/go` and
`~/.local/yara`:

```sh
source scripts/dev-env.sh
make build
```

The build fails with `package yara was not found in the pkg-config search
path` when pkg-config cannot see libyara; the script, or an exported
`PKG_CONFIG_PATH`, is the fix.

## Install

```sh
sudo make install                      # PREFIX=/usr/local by default
make install PREFIX=$HOME/.local       # no root
```

This installs:

| Path | Content |
|---|---|
| `$PREFIX/bin/cau` | the binary |
| `$PREFIX/bin/cau-mcp` | the MCP server |
| `$PREFIX/share/cau/rules/*.yar` | the bundled YARA rules |
| `$PREFIX/share/cau/signatures/hashes.txt` | the hash signature database |
| `$PREFIX/share/cau/signatures/fuzzy.txt` | the fuzzy-hash database (empty on purpose, see [Detection content](detection-content.md)) |
| `$PREFIX/share/man/man1/cau*.1` | the man pages |
| `$PREFIX/share/licenses/cau/LICENSE` | the license |
| `$PREFIX/share/doc/cau/` | the README and the changelog |
| `$PREFIX/share/bash-completion/completions/cau` | bash completion |
| `$PREFIX/share/zsh/site-functions/_cau` | zsh completion |
| `$PREFIX/share/fish/vendor_completions.d/cau.fish` | fish completion |

Print a completion script instead of installing it:

```sh
cau completion bash       > /etc/bash_completion.d/cau
cau completion zsh        > /usr/share/zsh/site-functions/_cau
cau completion fish       > /usr/share/fish/vendor_completions.d/cau.fish
cau completion powershell > cau.ps1
```

The optional scheduled-scan units are not installed by default:

```sh
sudo make install-systemd PREFIX=/usr
sudo systemd-sysusers /usr/lib/sysusers.d/cau.conf  # create the service account
sudo make install-config                # /etc/cau/cau.conf, the agent's configuration
sudo make install-logrotate             # /etc/logrotate.d/cau, for cau-defend's log
```

`cau defend` runs as `cau-defend.service`. It reads `/etc/cau/cau.conf`, and a flag
on the command line wins over the file. It defends by default, so set
`report-only = true` to watch a host first. That setting is only as safe as the file
it sits in: a cau.conf the agent refuses or cannot parse leaves it on its built-in
defaults, and those act rather than failing closed into report-only. A host that must
never act should put `--report-only` on the unit's ExecStart line instead, because
the command line wins over the file. Both packages install the configuration
and the rotation policy as conffiles, so local edits survive an upgrade.

The shipped Linux `cau-defend.service` grants `CAP_NET_RAW` and allows
`AF_PACKET` for default-on packet capture. Check those settings if a
custom unit reports unavailable packet coverage. [systemd capture setup](../packaging/systemd/README.md#packet-capture-in-cau-defendservice)

## Packages

The fastest supported install path. Every package is built, installed and
smoke-tested by CI on Debian, Kali Linux and Arch Linux — the CI job scans a
known-malicious sample with the installed binary before it publishes anything
(see [packaging.md](packaging.md) for the maintainer detail).

### Debian and Kali Linux

```sh
# GitHub release assets: cau_<version>-1_amd64.deb
sudo apt install ./cau_<version>-1_amd64.deb
```

Or add the signed repository once, and take updates through apt:

```sh
curl -fsSL https://<host>/pubkey.asc | sudo tee /usr/share/keyrings/cau.asc
echo 'deb [signed-by=/usr/share/keyrings/cau.asc] https://<host> stable main' \
    | sudo tee /etc/apt/sources.list.d/cau.list
sudo apt update && sudo apt install cau
```

The package installs `cau` and `cau-mcp` into `/usr/bin`, the YARA rules and
signature databases into `/usr/share/cau`, man pages, and shell completions for
bash, zsh and fish. A systemd timer (`cau-scan.timer`) ships with it but is not
enabled: `sudo systemctl enable --now cau-scan.timer` starts scheduled scanning.
Detections are content, not just the binary — update them with `cau update`.

Build the package from source yourself:

```sh
sudo apt install build-essential debhelper golang-go libyara-dev pkg-config
dpkg-buildpackage -us -uc          # needs a checkout with vendor/ committed
sudo apt install ../cau_*_amd64.deb
```

### Arch Linux

```sh
# from a checkout of this repository
cd packaging/arch && makepkg -si
# or, once published, from the AUR
yay -S cau
```

The `PKGBUILD` downloads the checksummed source asset for its `pkgver`; running
it from a checkout still builds that release. It builds from the vendored module
tree without contacting the Go module proxy or downloading a toolchain, and
stamps `pkgver` into both binaries. CI separately stages the current checkout
as a source archive so every change is packaged and tested before release. The packaged
scan and daemon units run as the unprivileged `cau` user (the defend unit runs as
root), so the package ships a
`sysusers.d` snippet that creates that system account (no home, no login shell)
at install time; on a host without systemd-sysusers, create it yourself with
`useradd --system --no-create-home --shell /usr/sbin/nologin cau` before
enabling any unit.

### What the package does not do for you

`cau selftest` refuses to trust content it cannot verify and exits 3 until an
integrity manifest has been recorded with `cau selftest --record`. That is the
documented behaviour, not a broken install: the manifest that ships in a
release is the one `cau selftest` verifies against.

## Release tarballs

The first tag, `v0.1.0`, was cut on 2026-11-04. Every `v*` tag triggers the CI
release job, which builds `cau-<tag>-linux-amd64.tar.gz` with the rules and
signatures and attaches it to the GitHub release together with `SHA256SUMS`,
the `cau_<version>-1_amd64.deb`, the `cau-kali_<version>-1_amd64.deb` and the
`cau-<version>-1-x86_64.pkg.tar.zst` — the packaging workflow builds those
packages, the release job downloads their artifacts and publishes them itself,
so a release carries them next to the source tarball and the signed update
bundle (the maintainer checklist is in [packaging.md](packaging.md)). Download
them from [the v0.1.0 release](https://github.com/s-b-repo/cau/releases/tag/v0.1.0),
or build from source.

### Which release assets are authenticated

`SHA256SUMS` is signed with the release key, and `cau verify-self` checks a
binary against it, but it only covers what the release job staged into its own
`dist/` before signing: the source tarball `cau-<version>.tar.gz`, the binaries
`cau-<version>-linux-amd64` and `cau-mcp-<version>-linux-amd64` (each also as a
`.tar.gz` and with a CycloneDX `.cdx.json`), the Android
binaries and archives `cau-<version>-android-arm64` and `cau-<version>-android-amd64`,
the Windows and macOS release archives, the update bundle
(`hashes.txt`, `manifest.json`, `manifest.json.sig`), the integrity baseline
`integrity.json`, the pinned public key `release-pubkey.hex` and the distro
packages built for the tag. Those are the assets a signed digest exists for, so
they are the ones that can be verified offline:

```sh
cau verify-self --from dist --pubkey release-pubkey.hex --name cau-v0.1.0-linux-amd64
```

The `.deb` and `.pkg.tar.zst` packages reach that `dist/` before the manifest is
signed: the release job waits for the packaging workflow's run, downloads its
artifacts and publishes them itself. Their digests are therefore in the signed
`SHA256SUMS` too, and a package can be checked the way any other asset is —
against the signed manifest, not against the page it was downloaded from:

```sh
# in a directory holding SHA256SUMS, SHA256SUMS.sig and the downloaded package
sha256sum --check --ignore-missing SHA256SUMS
```

Building the package from the signed source tarball yourself
(`dpkg-buildpackage -us -uc`, `makepkg -si`) remains an equally verifiable
alternative.

## Resource discovery

The binary looks for its signature database, rules directory and fuzzy
database in this order and uses the first that exists:

1. the flag (`--db`, `--rules`, `--fuzzy-db`)
2. the environment (`CAU_SIGNATURES`, `CAU_RULES`, `CAU_FUZZY`)
3. next to the binary (`<dir of cau>/signatures/hashes.txt`, `<dir of cau>/rules`)
4. the share directory relative to the binary (`<dir of cau>/../share/cau/...`)
5. `/usr/local/share/cau` and `/usr/share/cau`
6. the current working directory

When nothing is found, the error lists every path that was tried. A missing
signature database is fatal; missing rules or a missing fuzzy database turn
that detector off with a message on stderr, because the README advertising a
feature that silently did not run was one of the bugs this fork fixed.

## Verify the installation

```sh
cau scan --file corpus/smoke/malicious/mimikatz_strings.bin --db corpus/smoke/hashes.txt
echo "exit $?"          # 1: a YARA rule matched
make eval               # validate the smoke corpus, run it, gate against the baseline
```
