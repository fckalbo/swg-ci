# Amastan AI-SWG — System Specifications

**Updated:** 2026-12-11  
**Audience:** IT architects, security engineers, procurement

Self-hosted AI Secure Web Gateway. Verdicts: Allow · Block · Isolate (remote browser).

This document mirrors the public Pricing / System requirements section. Numbers below cite released install guides and pack rules. Where we have not published a support matrix yet, we say so in plain words — ask us.

## 1. Product summary

Amastan inspects outbound web traffic on infrastructure you run, applies allow / block / optional remote-browser decisions, and keeps verdicts and logs on site.

## 2. Editions (what is on by default)

| Module | Lite | Community | Business / Company |
|--------|------|-----------|--------------------|
| Core filter + admin | on | on | on |
| Remote browser (Firefox) | on | on | on |
| AI for unknown sites | off | on | on (pack / layout) |
| File scan (ClamAV) | off | on | pack / layout |
| DLP detect/flag | off | on (included) | licensed add-on (`dlp_scanning`) |
| Shadow IT / cloud apps | off | on (included) | licensed add-on (`shadow_it_analytics`) |
| Mail-link controls | off | on (included) | licensed (`email_filtering`) |
| Investigation cases (scaffolding) | off | on (preview) | pack / layout |
| Service HA on one appliance | off | off | Business light / Company HA layouts |

## 3. Capacity (published packs)

| Pack | People | vCPU (table) | RAM (table) | Disk (table) |
|------|--------|--------------|-------------|--------------|
| Community (free) | up to 25 | 6 | 16 GB | 120 GB |
| Business 50 | 50 | 6 | 24 GB | 150 GB |
| Business 100 | 100 | 8 | 32 GB | 200 GB |
| Company 300 | 300 | 12 | 48 GB | 300 GB |
| Company 500 | 500 | 16 | 64 GB | 500 GB |

Company 1000+ is sized with Amastan after a scoped load test — multi-node tables for thousands of users are not published until that work is done.

## 4. System requirements

| Topic | Requirement |
|-------|---------------|
| CPU — Lite | At least 4 cores |
| CPU — Community | At least 6 cores |
| CPU — Business / Company | See pack table (6–16 vCPU) |
| RAM — Lite | Minimum 12 GiB (1 secure-browser session); 16 GiB recommended (3 sessions) |
| RAM — Community | Minimum 16 GiB (1 secure-browser session); more RAM adds seats |
| Session math | ~2.5 GiB (2560 MiB) reserved per Firefox session; never above 10 |
| Disk — Lite | At least 80 GB |
| Disk — Community | At least 120 GB |
| Network cards | One enough (Linked); Isolated needs two |
| Host / hypervisor | KVM / QEMU (Proxmox, virt-manager, plain QEMU), UEFI boot, secure boot off, TPM 2.0 |
| Other platforms | VMware, Hyper-V, bare metal: ask us |
| Console browsers | A current desktop browser; Admin UI HTTPS on management `:8443` |
| Windows agent | Windows 11. Windows 10 and Windows Server: ask us |

### Ports the customer network must allow

| Plane | Port | Purpose |
|-------|------|---------|
| Management | TCP 8443 | Admin UI (HTTPS) |
| Management | TCP 8080 | Redirect only to `:8443` |
| Data | TCP 80 / 443 | Staff web proxy |
| Data | TCP 8010 | Windows enrolment (HTTP) |
| Data | TCP 8443 | Windows control plane (HTTPS) |
| Data | TCP 4443 | Secure browser |
| Data | UDP/TCP 3478 (+ relay UDP as deployed) | TURN for secure browser |

Do not publish management ports to the internet. Do not “open everything.”

## 5. Honesty locks (public)

- DLP is detect-and-flag, not prevent.
- Not laptop antivirus / EDR.
- One Story / cases are scaffolding today.
- No PAC; agent uses a direct proxy path.
- Directory attribution is not an SSO / MFA replacement.
- HA is not part of Lite or Community; not a two-site claim unless sold as a project.
- Roadmap items (including Amastan Access) are planned only until they ship.

## 6. Documentation set

| Document | Contents |
|----------|----------|
| User / Client Guide | Day-1 operator flows |
| Admin Guide | Deploy, identity, policies, capacity |
| System Specifications | This document |
| CISO One-Pager | Executive brief (EN / FR / AR) |

## 7. Contact

Pilot and specifications questions: founder@amastansolution.com.
