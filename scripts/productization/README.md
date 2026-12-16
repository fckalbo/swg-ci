# Phase F host branding (`hide Ubuntu`)

Scripts to install customer-facing boot/console/SSH branding on a **disposable** Ubuntu 24.04 host. Do **not** run on the lab appliance.

## Lab safety

| Check | Meaning |
|-------|---------|
| `--i-am-a-disposable-vm` | Required for installs to the real filesystem (`/`). Omitted only with `--root`. |
| `/etc/amastan/lab-appliance` | If this marker file exists, `install-host-branding.sh` refuses immediately (lab break-glass host). |

The lab keeps its own SSH/tty model (`swg`, `scripts/ops/ssh-appliance-force-command.sh`). This slice does not change that.

## `install-host-branding.sh`

| Flag | Behaviour |
|------|-----------|
| `--root DIR` | Stage all file changes under `DIR` (offline tree). Skips `update-grub`, `update-initramfs`, and `systemctl`. No `--i-am-a-disposable-vm` needed. **Writes** under `DIR`. |
| `--dry-run` | Print planned actions only. **Never writes** files, with or without `--root`. |
| `--uninstall` | Restore paths from `/var/lib/amastan/host-branding-backup/` (or under `--root`). |
| `--grub-pbkdf2-file FILE` | Install GRUB superuser `amastan` from `password_pbkdf2 amastan …` lines. No cleartext passwords on the command line or in logs. Without this file, everything except GRUB superuser lines is installed. |

Backups: the first time each path is touched, the previous content is stored once under  
`/var/lib/amastan/host-branding-backup/`.

### GRUB edit password (later slice)

PBKDF2 for GRUB is **generated on the customer's box during setup wizard**, not baked into the image build pipeline in this slice. Image build / G2 may invoke the same installer but must supply `--grub-pbkdf2-file` from setup output when enabling edit protection.

## `accept-hide-ubuntu.sh`

Run after install on a disposable VM (or with `--root DIR` for file-only checks in CI).

Checks include: GRUB hidden defaults, Plymouth `amastan` theme, tty1 drop-in, tty2–6 masked, logind `NAutoVTs=0`, empty `/etc/issue`, sshd banner settings, `amastan-ssh-gate` present. On a live host it also runs `systemctl` / `sshd -T` and rejects user `swg`.

Exit non-zero with `FAIL:` lines; all checks must pass.

## Tests

From repo root:

```bash
./tests/productization/test_install_host_branding.sh
./tests/productization/test_amastan_ssh_gate.sh
./tests/productization/test_amastan_ssh_gate_cwd_clean.sh
./tests/productization/test_ssh_gate_verb_sync.sh
```