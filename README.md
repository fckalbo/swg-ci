# Amastan Secure Web Gateway

Amastan is a web gateway that runs on your own server as a virtual appliance. Every web request from your
company's computers passes through it. It decides whether to allow the site, block it, or open it safely in a
remote browser. It records who went where, so your security team can see and explain what happened.

It is an appliance you install, not a cloud service. It does not replace antivirus or EDR on your laptops.

## Editions

| | Lite | Community |
|---|---|---|
| Best for | rule-based filtering on a smaller server | up to 25 people |
| Allow, block, categories, block lists | yes | yes |
| Remote browser for risky sites (Firefox) | yes | yes |
| AI check for sites your rules do not know | no: unknown sites are allowed and logged (or blocked, your choice) | yes |
| Known-bad download scan | no | yes (fingerprints; not a laptop antivirus) |
| Data-leak alerts | no | yes (detect and alert; does not prevent) |
| Cloud apps and shadow IT view | no | yes |
| Email link protection | no | yes |
| Investigation case (person, PC, site, file, email) | no | started; the full one-screen view is on the roadmap |
| Licence | none needed | ships in the image |
| Minimum VM | 4 CPU, 12 GB RAM, 150 GB disk (the image ships at 80 GB: grow it before the first boot) | 6 CPU, 16 GB RAM, 150 GB disk |

Both editions include the Admin UI, live health, Windows agent enrolment, and HTTPS inspection with the
appliance's own certificate authority. Full list: https://amastansolution.com/features

## Install

Each edition is a disk image for a KVM or libvirt host (Proxmox, virt-manager, QEMU). The VM needs UEFI firmware
and a TPM 2.0 (emulated is fine).

1. Check the image with its `.sha256` file and copy it to the VM storage. The Community image is already 150 GB, so it
   needs no resize; grow the Lite image to 150 GB before the first boot.
2. Create the VM (UEFI, TPM 2.0, virtio disk and network) and start it. The first boot opens **Amastan Setup** on
   the console.
3. In Setup, enter the network (a management address and a data address), the accounts and the certificates, and
   encrypt the disk. **Write down the recovery code; it is shown once.** Setup ends with a self-test.
4. Open the Admin UI at `https://<management address>:8443`. Download the appliance CA from Certificates and
   trust it on every client; the Windows agent does this for you.
5. Point clients at the proxy `<data address>:80`, or enrol the Windows agent at `http://<data address>:8010`.

Step-by-step guides: [Lite](docs/release/r1/INSTALL-LITE.md) and [Community](docs/release/r1/INSTALL-COMMUNITY.md).

## Documentation

- Release notes: [`docs/release-notes/`](docs/release-notes/)
- Admin manual: [`docs/manuals/ADMIN-MANUAL.md`](docs/manuals/ADMIN-MANUAL.md)
- User manual: [`docs/manuals/USER-MANUAL.md`](docs/manuals/USER-MANUAL.md)

## Licence

Proprietary. Copyright © 2026 OdinZero. All rights reserved. See [LICENSE](LICENSE). This is not open-source
software.
