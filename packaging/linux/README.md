# Amastan agent for Linux: install and mass deployment

Supported: Ubuntu 22.04 / 24.04 and Debian 12 with GNOME (X11 or Wayland), amd64 (arm64 is built
from the same source; the appliance's self-update offers amd64 only).

The agent keeps the PC on the appliance's **data** address: enrolment on `http://<data address>:8010`
(plain HTTP, once), then the control plane on `https://<data address>:8443`, pinned to the appliance
CA and box key. It never talks to the management address (Admin UI, SSH).

## What the console download holds

Computers > Add computers > Linux (shown once the appliance has `SWG_AGENT_LINUX_RELEASED=1`):

| File | What it is |
|---|---|
| `per-appliance/amastan-agent_<version>_<arch>.deb` | The package with this appliance's pin inside (`/usr/share/amastan-agent/bundle`). Double-click it, or `apt install` it. |
| `amastan-agent_<version>_<arch>.deb` | The generic package (no pin), the same for every appliance. |
| `ca.crt`, `box-public-key.pem`, `appliance-address.json` | The pin file: this appliance's CA, its box key and its data / management addresses. The generic package needs them in `/etc/amastan-agent/bundle/`. |
| `README.md` | This guide. |

## One PC by hand

1. Double-click `per-appliance/amastan-agent_<version>_amd64.deb` (Ubuntu App Center / GNOME
   Software), or `sudo apt install ./amastan-agent_<version>_amd64.deb`.
2. The first-run window opens for the person at the screen (en / fr / ar): it shows the appliance
   and its check code. Compare the check code with the console (Computers > Add computers), type
   the one-time enrolment code, and give an administrator password.
3. No window (no desktop, or it was closed): menu "Amastan Agent" > "Enrol this PC", or
   `sudo amastan-agent enroll --server http://<data address>:8010 --code-file FILE` (FILE holds the
   code, mode 600; never put the code on the command line).

## Silent install with nobody signed in (preseeded code)

Before `apt install`, leave the one-time code (and, for the generic package, the pin file):

```
/etc/amastan-agent/enrol-code                      root:root 0600, the one-time code on one line
/etc/amastan-agent/bundle/ca.crt                   root:root 0644  (generic package only)
/etc/amastan-agent/bundle/box-public-key.pem       root:root 0644  (generic package only)
/etc/amastan-agent/bundle/appliance-address.json   root:root 0644  (generic package only)
```

`apt install` then enrols the PC from its postinst, before the service first starts, on the data
address `appliance-address.json` names (port 8010). Every enrolment check still applies (the pin
is checked before the code is spent; the management address and port 8080 are refused). The code
file is removed once spent; on a PC that is already enrolled it is removed unused (revoke that
code in the console). A failure does not fail the install: the PC stays not enrolled, the
code file is kept, and `sudo amastan-agent enroll --preseed /etc/amastan-agent` retries.

Check: `sudo amastan-agent status` says `enrolled: yes` and a `device_id`; after one or two minutes the
Computers page shows the PC, and `sudo jq -r .server /var/lib/amastan-agent/state.json` is
`https://<data address>:8443`.

## Ansible

One code per PC (Computers > Add computers > enrolment codes). Keep the codes in Ansible Vault.

```yaml
- hosts: linux_pcs
  become: true
  vars:
    deb: amastan-agent_1.1.0_amd64.deb          # the generic package from the download
  tasks:
    - name: Pin file folder
      ansible.builtin.file: { path: /etc/amastan-agent/bundle, state: directory, owner: root, group: root, mode: "0755" }
    - name: Pin file (this appliance's CA, box key and addresses)
      ansible.builtin.copy: { src: "{{ item }}", dest: /etc/amastan-agent/bundle/, owner: root, group: root, mode: "0644" }
      loop: [ca.crt, box-public-key.pem, appliance-address.json]
    - name: One-time enrolment code (from the vault, one per host)
      ansible.builtin.copy: { content: "{{ amastan_enrol_codes[inventory_hostname] }}\n", dest: /etc/amastan-agent/enrol-code, owner: root, group: root, mode: "0600" }
      no_log: true
    - name: Package
      ansible.builtin.copy: { src: "{{ deb }}", dest: "/root/{{ deb }}", mode: "0644" }
    - name: Install (enrols from the code, nobody needs to be signed in)
      ansible.builtin.apt: { deb: "/root/{{ deb }}" }
    - name: Enrolled?
      ansible.builtin.command: amastan-agent status
      register: st
      changed_when: false
      failed_when: "'enrolled: yes' not in st.stdout"
```

With the per-appliance package, skip the two pin-file tasks.

## Landscape (Ubuntu)

Run as a script (user root) on the computers you select, with the per-appliance package placed on
an internal web server or a Landscape repository, and one code per computer:

```sh
#!/bin/sh
set -eu
install -d -m 0755 /etc/amastan-agent
umask 077
printf '%s\n' "$AMASTAN_ENROL_CODE" > /etc/amastan-agent/enrol-code   # one code per computer
apt-get install -y /var/tmp/amastan-agent_1.1.0_amd64.deb
amastan-agent status
```

## Updates

The appliance offers a newer signed package to enrolled PCs over the pinned control plane
(`https://<data address>:8443`, never `:8010`); the agent refuses a downgrade and keeps the old
version running if the install fails. Operators publish a version by putting the new generic
`amastan-agent_<version>_amd64.deb` in the appliance's Linux agent folder (`SWG_AGENT_LINUX_DIR`).

## Remove

`sudo apt remove amastan-agent` undoes what the agent added (CA, proxy, browser policies, firewall
table and its boot unit) and lists what was removed and what is left; the enrolment stays. `sudo apt purge
amastan-agent` also removes `/var/lib/amastan-agent` and `/etc/amastan-agent`.

## Honest limits

- No tray icon yet: the agent has a status window (menu "Amastan Agent") and desktop notifications.
- On Wayland the clipboard is not watched (`dlp_clipboard:unsupported_wayland` on the console).
- A user with sudo can undo machine policy; the agent repairs it and reports `proxy_ok=false` until then.
- The anti-bypass firewall filters what this PC sends itself. Virtual machines and containers that
  reach the network through NAT on this PC (libvirt's default network, Docker or Podman run as root)
  go through the kernel's forward path, which the agent's table does not filter: their web traffic
  is not stopped. Guests on user-mode networking (rootless Podman, `qemu:///session`) are filtered.
- After a reboot, `amastan-agent-firewall.service` loads the firewall table again before the
  network is up. It loads only the exact table the agent last loaded: if that kept copy was
  changed, removed or cannot be read, nothing is loaded, the unit shows failed, and the console
  shows `firewall:restore_<reason>` with `proxy_ok=false` until the service has loaded the table
  again (its first tick once the appliance answers).
- Running `amastan-agent install-ca --system` by hand while the service runs can, rarely, undo the
  other area's keys in Firefox's `policies.json` (proxy and DoH, or the CA); the next tick puts
  them back.
- Chrome, Chromium, Edge and Brave trust CAs from each user's own NSS database, set by the session
  helper. A user who does not sign in again after a CA is retired, or after `apt purge`, keeps the
  old CA there. Remove it as that user: `certutil -d sql:$HOME/.pki/nssdb -L` lists it,
  `certutil -d sql:$HOME/.pki/nssdb -D -n "<nickname>"` removes it.

## Troubleshooting

- **KDE (or another desktop that is not GNOME), proxy not locked: Chrome shows a network error.**
  Chrome takes the desktop's proxy setting, which the agent sets only for GNOME (and in
  `/etc/environment`). On KDE, Chrome goes direct and the agent's firewall drops it: the browser
  shows a network error and nothing gets through. Lock the proxy on the appliance (Chrome then gets
  it by policy), or set the proxy in the desktop's own network settings.
- **`systemctl status amastan-agent-firewall` shows failed after a boot.** The journal line names
  the reason (`firewall:restore_hash_mismatch`, `_missing`, `_unreadable`, `_failed`). Nothing
  was loaded from a copy the agent did not write; the service loads the table again on its first
  tick once the appliance answers, and the console shows the reason until then.
