# G2 — Customer KVM qcow2 image build

Produces a **sanitized Community Standard** qcow2 from a **git ref** (never from the lab appliance). After a successful build, `export-appliance-formats.sh` also writes **raw**, **VHDX** (Hyper-V Gen 2 disk) and **OVA** (VMware UEFI + vmxnet3 + pvscsi, fixed memory) next to the qcow2, each with a `.sha256` sidecar. Set `IMAGE_RELEASE_SIGNING_KEY` to sign those blobs with the W4-S `sign-release-blob.sh` hook (offline / stub key only — CI never holds the release key). Customer publish still needs founder sign-off.

## Prerequisites (KVM build host)

- Ubuntu 22.04+ or similar with `/dev/kvm`
- `packer` 1.9+, `qemu-system-x86_64`, `docker`, `zstd`, `git`, **`ovmf`** (UEFI firmware)
- Enough disk for the image and the image bundle. The images are 150G virtual (Community) and 80G (Lite). The qcow2
  is thin, but the raw export takes the full size on a filesystem without sparse files (for example ntfs3), so a
  Community build can need well over 150G free at its peak (the raw file plus the qcow2 and the other exports)

The image targets **UEFI** (fgh-design §4.2), not legacy BIOS. The build VM uses **q35 + OVMF**
(`OVMF_CODE_4M.fd` / `OVMF_VARS_4M.fd` on Ubuntu). Customer and acceptance VMs need **UEFI firmware**
(Hyper-V Gen2, `qemu-system-x86_64` with pflash OVMF, etc.). No vTPM at build time — TPM enrol happens
on the customer first boot (G1).

**Release / Secure Boot build (optional):** point at the Microsoft-key OVMF pair:

```bash
export IMAGE_EFI_FIRMWARE_CODE=/usr/share/OVMF/OVMF_CODE_4M.ms.fd
export IMAGE_EFI_FIRMWARE_VARS=/usr/share/OVMF/OVMF_VARS_4M.ms.fd
```

## Ubuntu ISO pin

```bash
curl -fsSL https://releases.ubuntu.com/noble/SHA256SUMS | grep live-server-amd64.iso
```

Pinned in `packer.pkr.hcl` (24.04.5):

```
97f3d7ffb032c3eb3b23d2c8be9cc76e60c2c1f2c0146ba5ba9fe01cafae0fd8  ubuntu-24.04.5-live-server-amd64.iso
```

## Release build

Founder ceremony **F-b** must supply the production Community token file (not generated in CI).

```bash
export IMAGE_COMMUNITY_TOKEN_FILE=/secure/path/community-standard.token
./scripts/productization/image/build-qcow2.sh --edition community --version r1.0.0
```

Support access (breakglass) verify key: customer Community images carry only the committed
**`config/release/support-access-ed25519.pub`** (the founder's support-access public key, an Ed25519 PEM
public key, never a test key), committed and unmodified; the build fails without it, and
`--breakglass-pub` / `IMAGE_BREAKGLASS_PUBKEY_FILE` is refused there (proof builds need it for the QA
test key, `--dev` may name one). Lite still takes `IMAGE_BREAKGLASS_PUBKEY_FILE` and needs it for a release
build (`export IMAGE_BREAKGLASS_PUBKEY_FILE=/secure/path/vendor_breakglass_ed25519.pub`, then
`--edition lite`); FINDING LITE-SUPPORT-KEY-ANY-FILE stays open.

## Development build

```bash
./scripts/productization/image/build-qcow2.sh --dev --version g2-smoke \
  --iso /path/to/ubuntu-24.04.5-live-server-amd64.iso \
  --memory 4096 \
  --keep-on-error
```

Local ISO is verified against the pinned SHA-256 (`--iso`); default download URL is in `packer.pkr.hcl`.

**Failure artifacts:** `packaging/image/artifacts/serial.log` (QEMU `-serial`, kernel `console=ttyS0`), `packaging/image/artifacts/packer.log` (`PACKER_LOG=1`). Use `--keep-on-error` for `on_error=abort` (disk left in `artifacts/`).

**Autoinstall key:** `bootstrap-luks.key` is served from Packer's `http_directory`; `early-commands` curls it from the nocloud `s=http://…` URL (not from `/cdrom`).

**Storage (UEFI):** ESP partition has `grub_device: true` (curtin/partition + subiquity action storage). LUKS uses curtin `dm_crypt` with `keyfile:` (not inline `key:` or fictional `storage.keys`).

**GRUB (24.04.5, UEFI):** After the Tianocore/OVMF banner, `serial.log` should show Ubuntu GRUB, then a
`grub>` prompt from Packer’s `c` keystroke, then a kernel cmdline containing `autoinstall`, `ds=nocloud-net`,
and `console=ttyS0`. Subiquity should not prompt “Continue with autoinstall?”. If that prompt appears, the
seed URL did not load. A BIOS-only build (`machine_type=pc`) fails storage with “did not create needed
bootloader partition” — the ESP in `user-data` is UEFI-only.

Console banner: `DEVELOPMENT IMAGE: not for customers` (`/etc/amastan/image-policy`).

Packer uploads **`lib-provision.sh`** to `/var/lib/amastan-build/lib-provision.sh`, **`amastan-payload`** (host-built `amastan` / `amastan-priv`, licence token, breakglass pubkey), and **`amastan-images`** (docker saves), then sets **`AMASTAN_IMAGE_BUILD=1`** and writes **`/etc/amastan/image-build-in-progress`** so productization scripts accept the VM as an image build (not lab, not disposable-test). Shell scripts run as **`packer`** via `sudo`. Guest env paths are only under **`/var/lib/amastan-build/`** (never host `$HOME` or repo paths); the installed OS mounts `/tmp` small and `noexec` (W4-HW-d), so staging lives there, every shell step runs through `bash`, and `99-sanitize.sh` deletes the directory before the scan (a leftover fails the build). The factory LUKS key is read from **`/etc/cryptsetup-initramfs/cryptroot.key`** (never the process environment). Built-in licence token and breakglass pubkey come from **`/var/lib/amastan-build/amastan-payload/`** into `/etc/amastan/`; the signed-update public key (W4-U) goes to **`/etc/amastan/release/cosign.pub`**: customer images carry only **`config/release/cosign.pub`** (the founder's release public key; the build fails without it), proof builds the QA test key named by `--proof-build --release-pub` (never the CI stub, never a private key); **`00c-install-cosign.sh`** installs the SHA-256 pinned cosign (`cosign-versions.env`, same pin as CI) at **`/usr/local/bin/cosign`**, the fixed path the updater runs; licence keyring: a Community image keeps only **`config/license/keyring/amastan-2026-2.pub`** (the founder's licence public key; a release build fails without it, `lib-licence-keyring.sh`), a Lite image keeps `amastan-2026-1.pub` (FINDING LITE-OLD-KID), and no image carries `vendor_ed25519.pub`. Image bundles: **`scripts/release/export-images.sh`** → `artifacts/images/`, loaded by `03-preload-images.sh` from `/var/lib/amastan-build/amastan-images` (release builds fail if missing). Host **`build-qcow2.sh`** builds CLI with Go **≥ 1.23** (`IMAGE_GO`, else `go`, else `~/.local/go/bin/go`). **`99-sanitize.sh`** removes build markers, `packer`, and sudoers before `scan-image-secrets.sh`.

## Container image bundle

From the same git ref:

```bash
./scripts/release/export-images.sh --ref "$(git rev-parse HEAD)" --output packaging/image/artifacts/images
```

**Dependencies:** Docker with `docker compose`, digest-pinned Community layout (`scripts/release/lib-community-compose.sh`), and a stub or real `.env` for interpolation (`export-images.sh` can write a CI stub). **Goblin** bundles need `compose/goblin*.yml` or `compose/fragments/goblin*.yml` in the tree (slice **A2**); those fragments add services that `export-images.sh` pulls and saves as `goblin*.tar.zst`. There is no `scripts/goblin/save-images.sh` in this mirror — use **`export-images.sh`** only. Release `build-qcow2.sh` runs it when `artifacts/images/` has no `*.tar.zst` yet.

Requires **digest-pinned** images in the Community lite compose stack. Goblin / remote-browser images are pulled in automatically when a `compose/goblin*.yml` or `compose/fragments/goblin*.yml` file exists (expected with slice **A2**).

## SSH policy

Default **`breakglass`:** `sshd` masked until vendor breakglass opens SSH; no shipped `authorized_keys`. `--ssh-policy none` keeps SSH fully masked. Hardening drop-in `files/sshd_config.d-amastan-hardening.conf` (PasswordAuthentication/PermitRootLogin no) is installed regardless; breakglass remains the only supported remote login path and binds to the management plane only when open.

## OS hardening (W4-OS, free Ubuntu 24.04 LTS)

The appliance image stays on **free Ubuntu 24.04 LTS**. **Ubuntu Pro / ESM is out of scope** (founder decision). Packer runs `scripts/04-harden-os.sh` after host install and before sanitize.

Hardening gate: an **Amastan hardening baseline** (CIS-aligned subset of ~26 controls). It is not a full CIS benchmark / OpenSCAP evaluation (that is a later task). Non-CIS Amastan controls use `AMASTAN-n` ids in `cis-exceptions.txt`.

| Artefact | Role |
|----------|------|
| `files/sysctl.d-99-amastan-hardening.conf` | Kernel/sysctl baseline (rp_filter, no redirects, log martians; `ip_forward=1` for SWG) |
| `files/sshd_config.d-amastan-hardening.conf` | sshd hardening consistent with the management-plane lock |
| `files/apt-conf.d-20auto-upgrades` / `50unattended-upgrades` | Unattended upgrades: **security pocket only**, **never auto-reboot** |
| `files/apt-preferences.d-amastan-holds` | Hold/blacklist `linux-*`, `docker*`, `containerd*` until **W4-U** |
| `files/systemd-apt-daily*.service.d-amastan-timeout.conf` | Short `TimeoutStartSec` so offline mirrors do **not stall boot** |
| `cis-exceptions.txt` | Baseline exceptions for `check-cis-l1.sh` (short ids `1.1.x` / `AMASTAN-n`; **id + reason + compensating control + owner**, tab-separated); unexplained FAILs fail every build |
| `cis-oscap-exceptions.txt` | OpenSCAP exceptions for `check-cis-oscap.sh` (full XCCDF rule ids, same four fields; a reason-only line is refused) |
| `cis-oscap.pin` | OpenSCAP / ComplianceAsCode pin: `CONTENT_SHA256`, `PROFILE=cis_level1_server`, benchmark version |
| `package-set.txt` | Documented intentional host package set (autoinstall + provision) |
| `package-forbidden.txt` | Forbidden package names/globs (`gcc-*`, `linux-headers-*`, Pro clients, …) |
| `scripts/check-cis-l1.sh` | Amastan hardening baseline checker (CIS-aligned subset) |
| `scripts/check-cis-oscap.sh` | W4-OS-CIS gate: verify content sha256, evaluate ARF vs exceptions, optional `docker --network none` oscap |
| `scripts/check-package-set.sh` | Fails the build when a forbidden package (exact or glob) is installed |

`build-qcow2.sh` validates the exceptions/forbidden lists and the OpenSCAP gate script on the host before Packer. The live image re-runs the Amastan baseline checkers inside `04-harden-os.sh`. Full OpenSCAP assessment uses a digest-pinned content image (`--network none`); replace the placeholder `OSCAP_IMAGE` digest in `cis-oscap.pin` before a proof assess. Release notes may say only: assessed against CIS Ubuntu 24.04 Level 1 Server (benchmark vX): N pass, M documented exceptions — never "CIS certified".

**Disk layout (W4-OS-CIS §3 / W4-HW-d):** ESP + `/boot` outside LUKS; LVM `vg0` inside LUKS2 with separate `/`, `/tmp`, `/var`, `/var/tmp`, `/var/log`, `/var/log/audit`, `/home`, and `/var/lib/docker`.

**Proof builds** (`--proof-build`) use the same hardening profile; they differ only by the known boot-menu password marker and banners (`proof_build=yes`). They are **LabDocs / QA test-only** and must never be published as customer images without founder sign-off.

Offline fixture tests: `tests/productization/image/test_os_hardening.sh`, `test_w4_os_cis_gate.sh`, `test_w4_os_cis_lvm_layout.sh`.

## Platform formats & guest support (W4-HW-b)

| Artefact | Role |
|----------|------|
| `scripts/productization/image/export-appliance-formats.sh` | qcow2 → raw / VHDX / OVA + `.sha256` (+ optional `.sig`) |
| `packaging/image/templates/vmware/amastan.ovf.tmpl` | OVF: UEFI, vmxnet3, pvscsi, memory reservation locked (no memctl reclaim) |
| `packaging/image/templates/hyperv/New-AmastanVM.ps1` | Gen 2 VM helper; `DynamicMemoryEnabled = $false` |
| `packaging/image/scripts/05-platform-support.sh` | Installs qemu-guest-agent, open-vm-tools, linux-cloud-tools-common + linux-cloud-tools-<kernel> (Ubuntu's Hyper-V daemons); merges storage modules; pins cloud-init. Runs before 04-harden-os (linux-* holds, package gate) |
| `files/systemd/*/amastan-virt.conf` | `ConditionVirtualization=` gates so each guest tool starts only on its hypervisor |
| `files/initramfs-tools-modules-amastan-storage` | virtio, vmw_pvscsi, hv_storvsc, nvme, megaraid_sas, smartpqi, ahci |
| `files/cloud.cfg.d-99-amastan-datasource.cfg` | `datasource_list: [ NoCloud, None ]` (never probe VMware/Azure) |
| `scripts/productization/image/boot-test-storage-controllers.sh` | `--list` offline; `--boot --qcow2` on a KVM host for virtio/nvme/ahci |

Offline gates: `tests/productization/image/test_hw_b_*.sh`.

## Layout

| Path | Role |
|------|------|
| `packer.pkr.hcl` | QEMU builder + provisioners |
| `http/user-data` | Subiquity autoinstall: LUKS2 + LVM inside cryptroot + bootstrap key |
| `scripts/00-…99-sanitize.sh` | Docker, host, tag extract, preload, sanitize |
| `artifacts/` | Build host logs, source archive, image bundle (`images/`) |
| `artifacts/qcow2/` | Packer QEMU output only (deleted/recreated on `-force`) |

## `/opt/amastan` source archive (allowlist)

`build-qcow2.sh` does **not** `git archive` the full repo. It archives only paths listed in
`packaging/image/amastan-source-paths.txt` (see `scripts/productization/image/lib-amastan-source-archive.sh`).
That keeps lab scripts, `docker-compose.lab-appliance.yml`, and dev trees out of the image without
maintaining a growing `export-ignore` blocklist.

`.gitattributes` `export-ignore` is a **secondary** guard (tests, `config/lab/`, `config/pomerium/`,
`config/pilot-connect/`, and similar paths under allowed directories).

| Top-level (dirs unless noted) | Role |
|-------------------------------|------|
| `docker-compose*.yml` (community stack only) | Compose + lite layout |
| `compose/layout/`, `compose/modules/` | Module / layout overlays |
| `config/` (minus export-ignore) | Runtime config; customer `config/pilot-allowlist.txt` |
| `config/lab/` (repo only, not archived) | Lab pilot allowlist overlay |
| `deploy/`, `monitoring/`, `packaging/`, `data/` | Ship / branding / placeholders |
| `appliance-cli/`, `ai-lite/`, `admin-ui/`, `client/`, `sidecar/`, `host-agent/`, `ingesters/`, `my-wasm-filter/` | Builds & runtime |
| `scripts/productization/`, `scripts/runtime/`, `scripts/community/first-boot.sh` | Host + first boot |
| `scripts/appliance/lib-modules.sh`, `resolve_modules.py` | Community compose argv |
| `scripts/identity/keycloak_configure_ai_swg.py` | Keycloak realm init (compose keycloak-init) |
| Root `Dockerfile*`, `.env.example`, `LICENSE`, `PRODUCT.md` | Build context |

CI runs `tests/productization/image/test_source_archive_scan.sh` — allowlisted archive extracted to
`opt/amastan` then `scan-image-secrets.sh`.

## Bootstrap LUKS key in `/boot` (honest)

The installer copies `cryptroot.key` into the **cleartext** `/boot` initramfs so the factory
bootstrap can unlock without a prompt (`cryptsetup-initramfs` `KEYFILE_PATTERN`; see
`/usr/share/doc/cryptsetup-initramfs/README.initramfs` on the image). Anyone with the qcow2 can
extract that key until G1 enrol replaces it.

**G1 handoff:** `scripts/productization/disk-encryption/first-boot-enrol.sh` — `step_remove_bootstrap()`
runs `cryptsetup luksRemoveKey` with the staged bootstrap key, removes
`/etc/initramfs-tools/conf.d/amastan-bootstrap-key.conf`, and `update-initramfs -u -k all`. Full
enrol also runs recovery + TPM/manual paths in `step_add_recovery` / `step_tpm_bind` before removal.

**Still incomplete in tree today:** G1 does **not** explicitly delete `/etc/cryptsetup-initramfs/cryptroot.key`
or rewrite `/etc/crypttab` away from the bootstrap keyfile path; post-enrol unlock is intended to use
clevis / recovery, not the factory file. Do not treat the image as customer-safe until enrol finishes.

## First boot (design vs tree)

Expected (fgh-design §5.5 + G1):

1. Initramfs unlocks LUKS with factory bootstrap key (installer-built initrd)
2. `amastan-bootstrap-stage.service` → `/run/amastan/bootstrap.key`
3. `amastan-luks-reencrypt-resume.service` → online reencrypt resume
4. tty1: `amastan setup` until `/etc/amastan/setup.done`, then `amastan console`
5. After setup apply: `amastan-stack.service` starts containers from `runtime.env`

**Mismatches to track (honest):**

| Item | Design / G1 | This slice |
|------|-------------|------------|
| `amastan-stack.service` | systemd unit on host | Installed by image host script; starts after `setup.done` (D-12 apply) |
| `amastan` binary | Packer ships CGO build | Archive only unless CTO pre-installs binary on build host |
| Community token verify | Sidecar reads sealed token | `SWG_LICENSE_KEY_FILE` in `runtime.env` (D-12); token at `/etc/amastan/swg-license.key` from image build |
| Goblin `:4443` | Data plane remote browser | Compose fragment not in tree until A2 |
| `crypttab` mapper name | `cryptroot` | Autoinstall must match curtin LUKS mapper — verify on first KVM boot |
| TPM / Clevis | First-boot enrol | Requires TPM in VM firmware; without TPM, setup passphrase path per G1 |

## Needs live verification (C3 — CTO on a KVM host, UEFI)

```bash
./scripts/productization/image/build-qcow2.sh --dev --version g2-smoke
qemu-img info packaging/image/artifacts/amastan-g2-smoke.qcow2
# Boot acceptance VM with OVMF (not SeaBIOS):
sudo apt-get install -y ovmf
VARS=$(mktemp /tmp/amastan-ovmf-XXXX.vars)
cp /usr/share/OVMF/OVMF_VARS_4M.fd "$VARS"
qemu-system-x86_64 -enable-kvm -m 4096 -smp 4 \
  -machine q35,accel=kvm \
  -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd \
  -drive if=pflash,format=raw,file="$VARS" \
  -drive file=packaging/image/artifacts/amastan-g2-smoke.qcow2,if=virtio,format=qcow2 \
  -nographic -serial mon:stdio
# Expect: LUKS unlock without passphrase prompt, setup wizard on tty1, serial may show login (see below)
#
# Factory bootstrap (expected until Setup → Storage):
#   One LUKS keyslot + initramfs cryptroot.key — disk unlocks without operator passphrase
#   or Clevis token until first-boot enrolment runs from setup Storage.
#
# Boot test (after image is built — mount or live VM):
#   id packer; id swg; id build                    # must fail
#   find / -xdev -name authorized_keys 2>/dev/null # empty
#   test ! -e /var/lib/amastan-build
#
# Boot test (Storage step — G1 enrolment):
#   1. Complete setup wizard through Storage (disk encryption).
#   2. Reboot; factory bootstrap key file must not unlock LUKS (cryptsetup open fails).
#   3. lsinitramfs /boot/initrd.img-* | grep cryptroot.key  # must not match
#   4. Clevis/TPM path (or operator passphrase staged at enrol) unlocks root.
#
# Welcome on 8 GiB RAM (L1 Lite minimum 12 GiB): step 1 shows below-minimum text, not
# "Suggested layout: Standard".
#
# Serial console (`amastan login:` on ttyS0): kernel cmdline includes console=ttyS0 for
# installer/Packer logging. Ubuntu enables serial-getty@ttyS0 by default.
# On a sealed image: root is locked (autoinstall disable_root); no local login users except
# via breakglass SSH once opened. Serial login is not a supported operator path — prefer
# tty1 setup wizard. 99-sanitize masks serial-getty@ttyS0 on the shipped image.
sudo guestmount -a packaging/image/artifacts/amastan-g2-smoke.qcow2 -m /dev/sda1 /mnt
sudo ./scripts/productization/scan-image-secrets.sh /mnt
sudo guestunmount /mnt
```

## Validate offline (no KVM)

```bash
./scripts/productization/image/build-qcow2.sh --print
packer fmt -check packaging/image/packer.pkr.hcl
bash tests/productization/image/test_scan_image_secrets.sh
```