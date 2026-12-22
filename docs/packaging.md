# Packaging and distribution

CAU ships as source and as distro packages for Debian, Kali Linux, Arch Linux,
and Fedora (RPM CI leg). Every package is built and *tested* by CI: a package
that installs but cannot detect a known sample fails the pipeline. This document
is the maintainer guide; the user-facing instructions live in
[installation.md](installation.md).

## What CI does

`make ci` is the engine gate (lint, tests, race, rules lint, coverage gate, eval
baseline). `.github/workflows/package.yml` is the packaging gate, on every push,
every pull request and every tag. The `pull_request` trigger is a
`paths-ignore` list, so a change confined to Markdown, wiki or docs gets no
runner time; packaging, scripts and `debian/` changes run the gate. Each job carries a
bounded runtime:

| Job | Container | Builds | Then |
|---|---|---|---|
| `Debian (.deb, x86_64)` / `Debian (.deb, arm64)` | `debian:trixie` | source + binary `.deb` (the source package is built from the tag tarball) | `apt install ./cau_*_<arch>.deb`, then `scripts/package-smoke.sh` |
| `Kali Linux (.deb, x86_64)` / `Kali Linux (.deb, arm64)` | `kalilinux/kali-rolling:latest` | binary `.deb` | `apt install ./*.deb`, then smoke test |
| `Arch Linux (.pkg.tar.zst, x86_64)` / `Arch Linux (.pkg.tar.zst, arm64)` | `archlinux:latest` / `menci/archlinuxarm:latest` | `.pkg.tar.zst` from the `PKGBUILD`, with the current checkout staged as source | `pacman -U`, then smoke test |

Both architectures are built natively, not cross-compiled: the arm64 jobs run
on an arm64 runner (`ubuntu-24.04-arm`), so the cgo binding to libyara is
compiled, not translated, and the package is the one an arm64 user actually
gets. `arch=('x86_64' 'aarch64')` in the PKGBUILD is the declaration of that,
and `.SRCINFO` carries both entries.

Nothing here publishes: each leg uploads its package as a workflow artifact and
nothing else. The release workflow (`.github/workflows/release.yml`) is the
single publisher. On a `v*` tag it waits for this workflow's run for the same
commit, downloads the six package artifacts into its own `dist/` and only then
signs `SHA256SUMS`, so the signed manifest covers the `.deb`, the Kali `.deb`
and the `.pkg.tar.zst` next to the source tarball, the binaries and the signed
update bundle; one `action-gh-release` step then publishes `dist/` in full, and
a leg that failed to build fails the release instead of shipping a package no
digest authenticates. The checkout is full-depth, so `git describe` stamps the
tag version into a package instead of a commit sha.

The build job transfers the staged assets to the `release` environment's
publish job. Configure that environment with the
`CAU_RELEASE_SIGNING_KEY` secret and the matching `CAU_RELEASE_PUBLIC_KEY`
variable. For the first signed release, generate the pair with
`cau bundle keygen --out <protected-directory>` and back up the private key
in your signing vault. Keep the same key for later releases so existing
verifiers can keep using their trusted public key. The signing step checks
the signed manifest against all staged assets before the publisher runs.
[GitHub environments](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments)

```sh
gh secret set CAU_RELEASE_SIGNING_KEY --env release < "$CAU_SIGN_DIR/cau-release.key"
gh variable set CAU_RELEASE_PUBLIC_KEY --env release < "$CAU_SIGN_DIR/cau-release.pub"
```

The source-archive script checks selected source paths against the public
repository layout before writing the archive. Release staging checks Debian,
Kali and Arch package member paths against the public install list before
copying the validated packages into `dist/`. The packaging workflow runs
the same staging check against its built artifacts. Update these checks when an
authorized public source area or installed path changes. `make pipeline-check`
exercises both checks offline with harmless fixtures. It uses Python 3,
`dpkg-deb` and zstd in addition to the ordinary shell tools.

`scripts/package-smoke.sh` is distro-agnostic and asserts the behaviour a user
buys the package for:

- the malicious smoke sample is caught **with zero flags** (exit 1), the benign
  one stays clean (exit 0), and the JSON verdict names itself malicious;
- the man pages, all three shell completions (bash, zsh, fish), the license,
  the YARA rules, the signature database and the scheduled-scan unit are
  installed;
- the version stamped into the binary is the release version, not `dev`;
- `cau selftest` still fails closed (exit 3) rather than trusting unrecorded
  content;
- SARIF output is SARIF 2.1.0, so a CI consumer can parse it.

## Debian and Kali Linux

The package is in `debian/` and is deliberately simple: it is not built with
`dh-golang`, because the cgo dependency on libyara and the Go modules that are
not packaged in Debian (`go-yara`, `ssdeep`, `tlsh`) make a vendored,
Makefile-driven build the path with the fewest moving parts.

**The vendored Go module tree is committed.** That is what makes an offline build
possible on buildds and in a container, and `debian/rules` sets
`GOFLAGS=-mod=vendor` and `GOPROXY=off` so a missing `vendor/` fails loudly
instead of silently trying to fetch. Refresh it with `go mod vendor` and commit
the result.

```sh
# from a clean checkout
sudo apt install build-essential debhelper golang-go libyara-dev pkg-config
dpkg-buildpackage -us -uc        # source + binary, unsigned
sudo apt install ../cau_*_amd64.deb
```

| Path | Content |
|---|---|
| `/usr/bin/cau`, `/usr/bin/cau-mcp` | the scanner and the MCP server |
| `/usr/share/cau/rules/*.yar`, `/usr/share/cau/signatures/*.txt` | bundled detection content |
| `/usr/share/man/man1/cau.1`, `cau-mcp.1` | man pages |
| `/usr/share/{bash,zsh,fish}/completions/...` | completions, all three shells |
| `/usr/lib/systemd/system/cau-{daemon,defend,scan,update}.service`, `cau-{scan,update}.timer` | optional scheduled-scan units |
| `/usr/lib/tmpfiles.d/cau.conf` | creates `/var/log/cau` and `/var/lib/cau` at install and at boot |
| `/usr/share/doc/cau/`, `/usr/share/licenses/cau/LICENSE` | docs and license |

Runtime behaviour worth knowing before you ship an update:

- `debian/cau.postinst` creates the unprivileged system user `cau` that the
  daemon, scan and update units run as (defend runs as root). On `remove`, the
  user stays (a reinstall must keep the uid the quarantine vault was written
  with); `purge` removes it.
- It also creates `/var/log/cau` and `/var/lib/cau`, because
  `cau-defend.service` cannot create the directory it appends to: systemd opens
  a unit's standard output *before* it applies `LogsDirectory=`, so that unit
  fails to start with `Failed at step STDOUT`, status 209, until the directory
  exists. `packaging/cau.tmpfiles` is the portable form of the same rule —
  applied by the systemd package's dpkg trigger and at every boot — so the RPM
  and source installs get it from `make install-systemd` rather than from a
  postinstall. Both directories are owned by the `cau` service user, the only
  ownership the shipped units leave open: the scans run as `cau` and defend runs
  as root. The vault's contents stay root-owned 0600.
- The units are installed but never enabled or started: a security scanner that
  starts walking the filesystem at install time is a surprise, not a feature.
  `systemctl enable --now cau-scan.timer` is the operator's decision.
- `debian/watch` resolves the upstream tarball from `v*` tags on GitHub, so
  `uscan` and `git-import-orig` find new versions with no manual edit.
- Signature database updates are separate from the package: `cau update` pulls
  a signed bundle (or the operator replaces
  `/usr/share/cau/signatures/hashes.txt` by hand), so detection content can move
  faster than a distro package.

Kali Linux is Debian-derived, so the same `.deb` installs there; the CI job runs
the build and the smoke test on `kalilinux/kali-rolling` to prove it rather than
assume it.

## Arch Linux

`packaging/arch/PKGBUILD` and `packaging/arch/.SRCINFO` build the same install
from the same Makefile targets:

```sh
cd packaging/arch
makepkg -s --noconfirm       # build and install missing deps
sudo pacman -U ./cau-*.pkg.tar.zst
```

Notes:

- The build uses the committed `vendor/` tree with `GOFLAGS=-mod=vendor` and
  `GOPROXY=off` in both build and install phases, so an AUR build never reaches
  the module proxy. `GOTOOLCHAIN=local` requires a sufficiently new installed Go
  compiler rather than allowing an automatic toolchain download.
- Both binaries use the Makefile's `-trimpath -buildmode=pie` flags, matching
  the Debian build's reproducibility and executable hardening settings.
- `VERSION=${pkgver}` is passed to `make install` because a release tarball has
  no `.git` directory: without it the binary is re-stamped `dev`.
- `packaging/cau.sysusers` must be tracked in git: the `package()` step installs
  it from the extracted source tree (the tarball excludes `packaging/arch` but
  keeps the rest of `packaging/`), and an untracked copy is a package with no
  `sysusers.d` snippet, so `systemctl enable cau-scan.timer` fails until the
  operator creates the `cau` account by hand.
- `cau` and `cau-edr` are both free in the AUR, Arch official has no `cau`
  package, and Debian has no source package by that name, so there is nothing to
  conflict with.

### Submitting to the AUR

```sh
git clone ssh://aur@aur.archlinux.org/cau.git cau-aur
cp packaging/arch/PKGBUILD packaging/arch/.SRCINFO cau-aur/
cd cau-aur
updpkgsums                 # fill in the tarball checksums
makepkg --printsrcinfo > .SRCINFO
git add PKGBUILD .SRCINFO
git commit -m "cau 0.1.0-1: initial release"
git push
```

The `.SRCINFO` must stay in sync with the `PKGBUILD`; CI compares it with
`makepkg --printsrcinfo` before building, so regenerate it before every push.
CI uses a staged copy of the recipe with a locally generated, checksummed
archive of the current checkout. The committed release source URL and checksum
remain the ones used by AUR users.

## The signed apt repository

A `.deb` that users fetch one at a time from a releases page is a fallback, not
a distribution channel. `scripts/apt-repo.sh` turns the CI `.deb` artifacts into
a signed repository that can be hosted statically:

```sh
# on a workstation with the CAU release GPG key
gpg --armor --export <key-id> > pubkey.asc
scripts/apt-repo.sh --suite stable --signing-key <key-id> --out /srv/repo dist/
rsync -av /srv/repo/ <static-host>:/repo/
```

It is built on the tools every Debian system already has (`dpkg-scanpackages`,
`gzip`, `gpg`) so it runs without aptly or reprepro, signs `Release` into both
`InRelease` and a detached `Release.gpg`, and prints the `sources.list` stanza
clients need. Publish next to it as `pubkey.asc` so clients can be pinned on it:

```
curl -fsSL https://<host>/pubkey.asc | sudo tee /usr/share/keyrings/cau.asc
echo 'deb [signed-by=/usr/share/keyrings/cau.asc] https://<host> stable main' \
    | sudo tee /etc/apt/sources.list.d/cau.list
sudo apt update && sudo apt install cau
```

Pinning the key with `signed-by` matters more than honouring every repository
key globally, and it is what lets the repository also serve Kali users, which
are Debian-based, without a second one.

## Releases

The release workflow (`.github/workflows/release.yml`) publishes a main
release, a patch release and a beta. The three differ only in where the
version comes from; everything after that is the same steps, so a beta is
built, signed and checksummed by exactly the path a tagged release takes.

| Trigger | Version | What it publishes |
|---|---|---|
| a `v*` tag | the tag (`v1.2.0` → `1.2.0`) | a main release; a later tag (`v1.2.1`) is a patch release |
| a push to `beta` | the last release's version plus the number of commits since it (`0.3.0-beta.4`) | a pre-release |
| `workflow_dispatch` | the version given | whatever that version names |

A tagged release is published only after the CI workflow's run of the same
commit is green, and only after the packaging workflow's packages are staged
into `dist/` — so the signed `SHA256SUMS` covers every asset the release
offers, and a packaging leg that failed to build fails the release.

1. Move the entry out of `Unreleased` in `CHANGELOG.md`. Put
   `<!-- release-notes: summary-only -->` on the first line of the release
   section to publish the changelog link and download verification instructions.
2. Bump `pkgver` in `packaging/arch/PKGBUILD` and sync `.SRCINFO`. Generate
   the source archive from the candidate commit with
   `scripts/source-archive.sh VERSION FILE COMMIT` and pin its SHA-256 in both
   Arch metadata files. The archive excludes these files, so the pin can be
   committed without changing the archive.
3. Bump `debian/changelog` to the same upstream version with a `-1` Debian
   revision; `debian/rules` derives the binary's version from it.
4. Merge the release PR after its checks pass. Verify the Arch checksum against
   the archive from the merged commit, then tag that commit with
   `git tag -a vX.Y.Z COMMIT -m 'CAU EDR vX.Y.Z'` and push that tag with
   `git push origin refs/tags/vX.Y.Z`.
5. The release workflow publishes the packages and the source tarball as one
   release: it stages the packaging workflow's artifacts for the commit into
   `dist/` before it signs `SHA256SUMS`, then uploads `dist/` in full. Run
   `scripts/apt-repo.sh` over the downloaded artifacts and republish the
   repository.

The release checks the packaging metadata before it builds anything: a tag
whose version the `debian/changelog` or the `PKGBUILD` does not carry fails
the release, because a `.deb` that says 0.2.0 under a v0.2.1 tag is a
mislabelled package and the signed digest then authenticates the wrong bytes.

### The beta

A push to the `beta` branch publishes a pre-release named
`<last version>-beta.<commits since the tag>`. The count is a function of the
commit, so the same commit always publishes the same beta: a re-run is the
same beta and not two. A beta carries the binaries, the source tarball, the
SBOMs and the signed manifest; it carries no distro package, because the
packaging workflow builds from a tag or from main and a beta is neither — a
beta that shipped a `.deb` would ship one built from a different tree.

### The pin that follows a release

The `PKGBUILD` pins the digest of the released source archive, and that digest
cannot be known before the release exists. The release workflow therefore opens
a pull request after publishing that pins it, and a human merges it. The
Arch package builds from the pinned archive; until the pin is merged it keeps
building the version it already had.

### The source tarball is a release asset, on purpose

The release job builds it with `git archive` (pathspec-excluding the distro
packaging, a fixed mtime, sorted names, zeroed owner/group, `gzip -n`), and the
`PKGBUILD` source URL points at that asset. GitHub's `/archive/<ref>/...tar.gz`
URLs are regenerated per request and are **not** byte-stable: the checksum
recorded from one fetch is not the bytes the next fetcher downloads, which is
exactly how the Arch build broke while the tree was unchanged. A fixed asset
gives the `PKGBUILD`, the Debian `.orig` tarball and `uscan` something they can
pin.

The packaging is excluded from the archive so that the checksum is a function of
the tagged *source* alone: editing `packaging/arch/PKGBUILD` or `debian/`
neither changes the tarball nor invalidates the recorded hash. The exclusion is
done with a pathspec, never with `.gitattributes` `export-ignore`, because
GitHub's codeload archive respects that attribute and `actions/checkout`
downloads the archive rather than cloning — marking `debian/` export-ignore
removes `debian/` from every CI checkout.

## Desktop build and signing

The native workflow builds Intel and Apple Silicon macOS tarballs and
Windows x64 and ARM64 ZIPs with static libyara. The jobs build unsigned
PKG and MSI fixtures and exercise installation, service start, upgrade, log
retention and uninstall on clean runners. The tests compare the versions
reported by CAU's inventory with each installer stage. The release workflow
signs the installers from the tested archives before staging package checksums.

| Release environment setting | Contents |
|---|---|
| `CAU_MAC_CERT_P12_B64`, `CAU_MAC_CERT_PASSWORD` | Base64 PKCS#12 with Developer ID Application and Installer private keys, and its password |
| `CAU_MAC_APP_IDENTITY`, `CAU_MAC_INSTALLER_IDENTITY` | Identity names from those certificates |
| `CAU_MAC_NOTARY_KEY_B64`, `CAU_MAC_NOTARY_KEY_ID`, `CAU_MAC_NOTARY_ISSUER` | Base64 App Store Connect API private key, key ID, and team issuer ID |
| `CAU_WINDOWS_CERT_PFX_B64`, `CAU_WINDOWS_CERT_PASSWORD` | Base64 Authenticode PFX with its private key and password |
| `CAU_WINDOWS_TIMESTAMP_URL` | HTTPS RFC 3161 timestamp server |

The GitHub `release` environment allows the `main` and `beta` branches and
tags matching `v*`. Add the signing settings there.

For macOS, create an Apple Account, enable two-factor authentication, and
enroll in the Apple Developer Program. Enroll the legal entity as an
organization if it will be CAU's publisher. The account holder can issue
Developer ID Application and Developer ID Installer certificates. Export
those identities with their private keys as a single password-protected
PKCS#12. Create a team API key in App Store Connect for notarization and
keep its `.p8` file private.
[Apple Developer Program enrollment](https://developer.apple.com/help/account/membership/program-enrollment/)
[Developer ID certificates](https://developer.apple.com/help/account/certificates/create-developer-id-certificates)
[App Store Connect team keys](https://developer.apple.com/help/app-store-connect/get-started/app-store-connect-api/)

Windows signing supports either an Authenticode PFX (default) or opt-in
**Azure Trusted Signing** (`CAU_WINDOWS_SIGNING_MODE=azure-trusted-signing` in
`scripts/sign-windows-installer.ps1`, enforcing `*.codesigning.azure.net` and
Microsoft-signed `Azure.CodeSigning.Dlib.dll`). Enterprise GPO ADMX/ADML
templates live under `packaging/windows/gpo/` (script/template-consumed keys,
not read directly by `cau.exe` v0.10.0), and `packaging/windows/cau.manifest` +
`versioninfo.json` provide `asInvoker` / `longPathAware` PE metadata templates.
See `packaging/windows/README.md` for details.
[Windows code signing options](https://learn.microsoft.com/windows/apps/package-and-deploy/code-signing-options)

For the optional commercial fleet relay (`cau-console`), macOS package and MDM
templates live in `cau-console/packaging/macos/` (`build-agent-pkg.sh`,
`uninstall-agent.sh`, `org.cau.agent.plist`, and the combined FDA + macOS 13+
Background Items template `org.cau.agent.mobileconfig`), and Windows MSI /
Intune templates live in `cau-console/packaging/windows/` (`CauAgent.wxs` and
`install-cau-agent.ps1`, using native Windows SCM `<ServiceInstall>` with
`--windows-service --windows-service-name CauAgent`; live Windows SCM
lifecycle verification remains external).

Release builds can optionally pin a single-line hex Ed25519 update public key
at link time via `PINNED_UPDATE_KEY` (or `CAU_UPDATE_PUBKEY_HEX`) in `Makefile`
(`-X main.pinnedUpdateKey=...`). When unset (the default), `cau update` stays
fail-closed and requires `--pubkey` or `$CAU_UPDATE_PUBKEY`.
`scripts/generate-vex.py` produces an honest OpenVEX v0.2.0 template from a
CycloneDX SBOM without fabricating clean statements.

Keep the certificate containers, key and passwords in release environment
secrets. Set the identity names, key ID, issuer and timestamp URL as release
environment variables. Pipe encoded files directly to GitHub CLI to keep
them out of shell history. Enter passwords through the masked prompts.

```sh
base64 < "$CAU_MAC_P12" | tr -d '\n' | gh secret set CAU_MAC_CERT_P12_B64 --env release
base64 < "$CAU_MAC_NOTARY_P8" | tr -d '\n' | gh secret set CAU_MAC_NOTARY_KEY_B64 --env release
gh secret set CAU_MAC_CERT_PASSWORD --env release

base64 < "$CAU_WINDOWS_PFX" | tr -d '\n' | gh secret set CAU_WINDOWS_CERT_PFX_B64 --env release
gh secret set CAU_WINDOWS_CERT_PASSWORD --env release
```

macOS signing verifies the code signature, PKG
signature and stapled notarization. Windows signs and verifies both
executables and the MSI. The MSI uses the numeric release version and permits
replacement between releases that differ only by a version suffix.

Once the release workflow is on `main`, test signed installers by dispatching
it with a version and `desktop-artifacts-only` enabled. Set
`desktop-platform` to `windows` or `macos` to test each signing setup
independently. Download the
`cau-desktop-installer-*` artifacts from that run. This mode finishes after
signing and signature verification without creating a GitHub release.
[Desktop installation](installation.md#desktop-installers)

## Remaining automation

- **Kali Linux repository.** Kali packages are built from Kali's own
  repositories. The `.deb` installs on Kali unchanged; landing it in Kali's repos
  is a submission to Kali's packaging queue, not a change to this code.
- **RPM CI coverage.** `.github/workflows/package.yml` builds, installs, and
  smoke-tests the x86_64 Fedora 43 RPM (`cau-fedora-rpm`), and
  `release-layout` now gates on it alongside Debian, Kali, and Arch. Still
  remaining: an arm64 RPM CI leg, live RHEL/Rocky/AlmaLinux/openSUSE testing
  (on openSUSE substitute `libyara-devel`, `pkg-config`, and `shadow`), and
  RPM GPG signing.
- **Linux MAC, container & Alpine/musl templates.** Draft templates live in
  `packaging/apparmor/usr.bin.cau`, `packaging/selinux/`,
  `packaging/container/` (Dockerfile + read-only DaemonSet + Flatcar /
  Bottlerocket / Fedora Silverblue notes), and
  `packaging/alpine/APKBUILD.in` (template for musl/`libyara`, not yet
  CI-built). None are built or enforced by CI yet; validate AppArmor in
  complain mode and SELinux in permissive mode on the target distro before
  enforcing. AppImage remains future work.
- **arm64 user-space libraries.** The arm64 package is built on an arm64 runner
  against that image's libyara, so it links only what the image provides. A
  distro that ships an older libyara than the base image would need a rebuild
  there; the same is true of every package here, and `dpkg` states the
  dependency.
