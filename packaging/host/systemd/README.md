# Host systemd units (G2 image build)

| Unit | Purpose |
|------|---------|
| `amastan-luks-reencrypt-resume.service` | Resume interrupted LUKS2 online re-encryption after initramfs unlock (encrypted root). |

**G2 image build responsibilities**

1. Install this unit to `/lib/systemd/system/`.
2. Copy every path in `packaging/host/disk-encryption.files` to `/opt/amastan/` (same relative paths; see `scripts/productization/lib-install-disk-encryption-tree.sh`).
3. Enable `amastan-luks-reencrypt-resume.service` (resume runs only under systemd with `INVOCATION_ID`).
4. Install `/etc/amastan/disk-encryption-required` (mode `0644`) — unencrypted root must fail self-test.
5. `systemctl enable amastan-luks-reencrypt-resume.service`.
6. Do **not** install `/etc/amastan/disposable-vm-test` on customer appliances.

The unit runs `first-boot-enrol.sh --resume-reencrypt` as root under systemd (`INVOCATION_ID` set). It does not use `amastan-priv`.