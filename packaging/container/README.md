# Container & Immutable Linux OS Deployment

Templates for running CAU EDR on containerized or immutable Linux hosts where
`/usr` is read-only (Flatcar Container Linux, Bottlerocket, Fedora
CoreOS/Silverblue, Talos-style nodes).

> **Verification status:** Template artifacts only — container image build and
> cluster deployment have not yet been executed in this audit environment.

## Key Constraints on Immutable / Containerized Linux

- **No pure-Go (`CGO_ENABLED=0`) build:** `cau` links `libyara` via cgo. Use
  the Debian-slim image (`Dockerfile`) rather than `FROM scratch`. An Alpine /
  musl template is available in `packaging/alpine/APKBUILD.in` (not yet
  CI-built).
- **Read-only `/usr`:** `cau update` cannot write to `/usr/share/cau/signatures`
  on immutable hosts. Deliver updated content into a writable path such as
  `/var/lib/cau/signatures` and pass `--db` / `--rules` (or `CAU_SIGNATURES` /
  `CAU_RULES`), or roll a new signed container image.
- **Kernel fallback hierarchy:** When BPF-LSM (`cau-kernel`) is unavailable
  (missing BTF, `bpf` not in `/sys/kernel/security/lsm`, or restricted container
  capabilities), `cau defend` falls back to `inotify` + `/proc` polling +
  `AF_PACKET` (with `io_uring` -> `epoll` fallback when `io_uring` syscalls are
  blocked by seccomp).

## Immutable Distro Notes

### Flatcar Container Linux / Fedora CoreOS
- `/usr` is read-only; `/etc` and `/var` are persistent and writable.
- Run the sensor container via a systemd unit (provisioned with Ignition /
  Butane) mounting `/:/host:ro`, `/var/lib/cau:/var/lib/cau`, and
  `/var/log/cau:/var/log/cau`.
- Keep detection content updates in `/var/lib/cau/signatures` (or bake content
  into each immutable image digest and verify with `cau selftest`).
- Optional BPF-LSM (`cau-kernel`) requires BTF (`/sys/kernel/btf/vmlinux`),
  `bpf` in the kernel `lsm=` boot parameter, and mounted `/sys/fs/bpf`
  (`findmnt -n -t bpf /sys/fs/bpf`).

### AWS Bottlerocket
- Bottlerocket has no general-purpose shell/package manager on the host OS; run
  CAU as a **Kubernetes DaemonSet** (`cau-daemonset.yaml`) or as a privileged
  host container configured via Bottlerocket settings (`settings.host-containers`).
- Keep `readOnlyRootFilesystem: true` and start in `--report-only` mode before
  granting write/response capabilities.
- Note SELinux enforcing defaults on Bottlerocket: validate mounts and labels
  before enabling active quarantine or firewall blocking.

### Fedora Silverblue / Kinoite (ostree)
- Prefer the container/DaemonSet pattern (or `toolbox`/`podman`) rather than
  layering `cau` directly onto the immutable host image; if layering the RPM
  with `rpm-ostree install cau-<version>.x86_64.rpm`, remember updates land on
  reboot and `/usr/share/cau/signatures` stays read-only (store updated DBs
  under `/var/lib/cau/signatures` with `--db`).
- Pair with `packaging/selinux/` (test in permissive mode first and inspect
  `ausearch -m avc`).
