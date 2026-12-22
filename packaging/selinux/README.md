# SELinux Policy Module (Draft Template)

`cau.te` and `cau.fc` are **draft** SELinux policy sources for RHEL, Rocky
Linux, AlmaLinux, and Fedora hosts. They mark `cau_t` `permissive` by default
so enabling the module will not lock out detection while you collect host-specific
AVC denials.

> **Status:** Not yet built or runtime-validated on a live SELinux enforcing host.

## Build & Test Workflow (on Fedora/RHEL with `selinux-policy-devel`)

```sh
make -f /usr/share/selinux/devel/Makefile cau.pp
sudo semodule -i cau.pp
sudo restorecon -Rv /usr/bin/cau /etc/cau /var/lib/cau /var/log/cau
sudo systemctl restart cau-defend.service
sudo ausearch -m avc -ts recent | audit2why
```

Once AVC denials are reviewed and added to a local module (and firewall/quarantine
transitions are tested for your exact watched paths), remove `permissive cau_t;`
from `cau.te`, rebuild, and reload.
