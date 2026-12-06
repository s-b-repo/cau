# Installation

## From source

Requires Go 1.24 or newer (see `go.mod`), libyara 4.3 or newer with its
development headers, and a C compiler plus pkg-config for the cgo binding.

```sh
sudo apt-get install -y libyara-dev yara pkg-config build-essential   # Debian/Kali/Ubuntu
git clone https://github.com/s-b-repo/cau.git
cd cau
make build            # produces ./cau
./cau version
```

The signature database, YARA rules and fuzzy database are discovered next to the
binary, under `<prefix>/share/cau`, `/usr/local/share/cau`, `/usr/share/cau`, or
the working directory; override with `--db` / `--rules` / `--fuzzy-db` or
`CAU_SIGNATURES` / `CAU_RULES` / `CAU_FUZZY`.

## Install the binaries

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
sudo make install-config    # /etc/cau/cau.conf
sudo make install-logrotate # /etc/logrotate.d/cau, for cau-defend's log
```

See [Running as a Service](Running-as-a-Service).

## From a signed release

Releases are signed. **Verify before you run** — see
[Updates and Self-Verification](Updates-and-Self-Verification):

```sh
# download the release assets, including SHA256SUMS and SHA256SUMS.sig, then:
cau verify-self --from . --pubkey release-pubkey.hex --name cau-vX.Y.Z-linux-amd64
```

A release that cannot verify itself against the signed `SHA256SUMS` should not be
trusted. The CI release job itself self-verifies before publishing, so a broken
or unsigned build never ships.
