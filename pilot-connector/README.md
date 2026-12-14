# SWG Agent (pilot-connector)

Desired-State Windows endpoint agent for AI-SWG / Amastan — Day-1 DLP rewrite.

## Binaries

| Binary | Session | Role |
|--------|---------|------|
| `cmd/swg-agent` | 0 / SYSTEM | Service: reconcile, USB/sync/share sensors, spool v2, flush, decisions, Named Pipe IPC |
| `cmd/swg-agent-tray` | interactive | Tray UI + clipboard/print bridges → IPC; HKCU PAC apply; justify replies |
| `cmd/swg-agent-cli` | admin | enroll, status, reconcile-once, dlp-flush |
| root `main.go` | — | Legacy `pilot-connect` CLI (compat) |

## Day-1 DLP architecture

```
Service (Session 0)                    Tray (Session 1+)
  hub: removable / sync / share          clipboard + print watchers
  spool v2 (append encrypted frames)     forward events via \\.\pipe\swg-agent
  POST /pilot/dlp/events (≤100)          justify prompt + PAC HKCU apply
  apply decisions[] (block/justify/…)
```

Channels emit `dest_class`: `usb`, `burn`, `sync_folder`, `network_share`, `clipboard`, `print`.

Local content scan: stream SHA-256 + SIT regex (PCI/SSN/AWS key/PEM/IBAN) + path heuristics.

## Appliance APIs (frozen)

- `GET /pilot/desired-state` / `POST .../ack`
- `POST /pilot/enroll` / `heartbeat`
- `POST /pilot/dlp/events` → **must consume `decisions[]`**
- `POST /pilot/dlp/justify`

## Build / test

```bash
cd pilot-connector
go test ./internal/domain/ ./internal/dlp/... ./internal/controlplane/ ./internal/engine/health/
GOOS=windows GOARCH=amd64 go build -o dist/SWG-Agent-Service.exe ./cmd/swg-agent
GOOS=windows GOARCH=amd64 go build -o dist/SWG-Agent.exe ./cmd/swg-agent-tray
GOOS=windows GOARCH=amd64 go build -o dist/swg-agent-cli.exe ./cmd/swg-agent-cli
```

Windows smoke: [`../scripts/pilot/smoke-dlp-day1.ps1`](../scripts/pilot/smoke-dlp-day1.ps1)

## Phase 2 (not Day-1)

Signed FS minifilter + WFP, screenshot, Outlook/MAPI, Bluetooth, RDP copy, browser native messaging, EDM/OCR, Authenticode.
