# Community seal / first-boot (no public qcow2 in this pass)

Vendored from LabDocs `VM Open Source` so the product tree can fail closed on secrets without the USB stick.

| Script | Finding |
|--------|---------|
| `preflight-seal.sh` | FB-A-007 dry-run: exit 1 if JWT private, `.env`, or monitoring secrets are present |
| `seal-community-disk.sh` | Same pre-scan; optional `virt-sysprep` only with `--really-sysprep` (default: dry-run) |
| `first-boot.sh` | Generate JWT + `.env` from examples; `chage -d 0` on `swg` |
| `cloud-init-user-data.yaml` | FB-A-008: `ssh_pwauth: false`, no `NOPASSWD:ALL` |

Do **not** export a public Community qcow2 until preflight is green on a **staging** disk.

Sidecar `/ready` is 503 when `TRITON_SOFT_HEALTH` or `SWG_ML_DISABLED` (FB-A-009). Keep `FAIL_OPEN=false`.
