# VMware Workstation Staging Playbook — AI-SWG Unified Appliance

**Branch:** `feature/phase2-channels`  
**Target:** Single-node Ubuntu 24.04 LTS guest on VMware Workstation  
**Purpose:** Forensic orchestrator comparison + staging deployment artifacts  
**Status:** Objective engineering assessment (no orchestrator verdict)

---

## Executive summary

This document presents **comparative engineering data** for running the unified SWG + GPU Edge AI platform on a single VMware guest. It does **not** prescribe Docker Compose or Kubernetes — stakeholders should weigh the matrices below against operational constraints.

Staging deploy artifacts (Compose-based, backward compatible with local lab):

```bash
sudo ./scripts/provision-appliance-host.sh    # once
cp .env.example .env
./scripts/deploy-vmware-staging.sh up         # SWG_STAGING_RAM_GIB=16|32|48
```

Validation: `./scripts/validate-vmware-staging-compose.sh` and `make production-gate`

Machine-readable comparison: [`config/staging/orchestration-comparison.yaml`](../config/staging/orchestration-comparison.yaml)

---

## 1. Orchestration architectural assessment — Docker Compose vs K8s

### 1.1 Scope

Both options run on the **same Ubuntu 24.04 host**. Phase 2 **netplan host-agent** modifies the host network namespace independently of either orchestrator. The question is which runtime layer adds the least friction for:

- Inline proxy throughput (HAProxy → Envoy → sidecar)
- GPU Edge AI infer over UDS + tmpfs spool
- Dual-NIC management vs data-plane separation

### 1.2 Inline packet latency

| Path element | Docker Compose (bridge) | Docker Compose (host / macvlan) | K3s + Flannel VXLAN | K3s + Calico IPIP | K3s + Calico eBPF | MicroK8s (default Calico) |
|--------------|-------------------------|----------------------------------|---------------------|-------------------|-------------------|---------------------------|
| Extra hop latency | ~0.1–0.3 ms / bridge hop | ~0 ms (host) or L2 direct (macvlan) | ~0.5–1.5 ms encaps | ~0.3–1.0 ms | ~0.2–0.8 ms | ~0.4–1.2 ms |
| Conntrack pressure | Low (single bridge) | Low–medium | Higher (overlay + NAT) | Higher | Medium | Higher |
| Service discovery | Embedded DNS (`envoy-a:80`) | **Broken on host mode** — literal IPs required | ClusterIP + CoreDNS | Same | Same | Same |
| Wildcard bind `*:80` | HAProxy container → published port | Native host socket | Requires hostNetwork DaemonSet or NodePort | Same | Same | Same |
| Dual-NIC binding | Netplan on host; bridge accepts on all interfaces | Macvlan can bind data NIC directly | CNI must not override data-plane routes | Route drift risk | Route drift risk | Route drift risk |

**Observed implication:** For SWG, TLS termination and ML infer dominate latency budgets (>10 ms typical). Bridge overhead is often negligible unless targeting >50k small-packet/sec. CNI overlay cost is measurable under high PPS but adds operational moving parts either way.

**`network_mode: host` trade-off (Compose):** Eliminates bridge NAT; **breaks** Docker DNS to Envoy backends. Requires reconfiguring `config/haproxy.cfg` to use `127.0.0.1:<host-port>` or macvlan IPs.

**`hostNetwork: true` trade-off (K8s):** Same DNS breakage; proxy pods typically deployed as DaemonSet with fixed node ports.

### 1.3 GPU pass-through complexity

| Stage | Docker Compose | K3s / MicroK8s |
|-------|----------------|----------------|
| VMware → guest | PCI passthrough or vGPU (identical) | Identical |
| Guest driver | NVIDIA 550+ + `nvidia-smi` | Identical |
| Container runtime hook | `nvidia-container-toolkit` + `nvidia-ctk runtime configure` | Same toolkit + **NVIDIA device plugin** DaemonSet |
| Workload declaration | `deploy.resources.reservations.devices: [{driver: nvidia, capabilities: [gpu]}]` | `resources.limits.nvidia.com/gpu: 1` + RuntimeClass |
| `--privileged` required? | **No** (modern CDI/GPU flags) | **No** (but hostPath UDS patterns often weaken posture) |
| Failure modes | Toolkit drift, wrong `default-runtime` | Plugin not ready, RuntimeClass mismatch, device plugin OOM |
| Moving parts count | ~2 (Docker + toolkit) | ~5 (+ API server, scheduler, device plugin, CNI) |

### 1.4 Control-plane memory overhead (single node)

| Component | Docker Compose stack | K3s (single server) | MicroK8s |
|-----------|---------------------|---------------------|----------|
| Orchestrator core | Docker engine ~250–400 MiB | Server + agent ~512–768 MiB | ~540–900 MiB |
| DNS | Embedded in Docker | CoreDNS ~30–70 MiB | Included |
| Metrics / addons | Optional (Prometheus in compose) | Metrics-server, Traefik optional ~50–200 MiB | Addons bundle |
| **Typical baseline** | **~250–450 MiB** | **~600–900 MiB** | **~600–1000 MiB** |

On a **16 GiB** staging VM, K3s baseline consumes **~4–6%** of RAM before any SWG workload — Compose baseline **~2–3%**.

### 1.5 Phase 2 netplan host-agent write-back loop

```
Admin UI → sidecar → UDS /run/ai-swg/host-agent.sock → privileged host-agent → netplan apply
```

| Factor | Docker Compose | Kubernetes |
|--------|----------------|------------|
| Who owns NIC IP/state? | **Host** (netplan) | **Host** (netplan) — same |
| Container network on NIC change | Bridge unaffected; published ports follow host | CNI routes may stale until node/CNI restart |
| Dual-NIC (mgmt + data) | Netplan binds IPs; HAProxy listens `*:80` on all host IPs | Must ensure Pod hostNetwork or host routing does not fight CNI |
| Rollback | `netplan try --timeout 120` | Same on host; **plus** pod reschedule risk if node taints |
| Sidecar dependency | UDS socket on host `/run/ai-swg/` | Same UDS path — **not** a Kubernetes Service |

**Observed implication:** Netplan is host-scoped in both cases. K8s adds a **second routing authority** (CNI) that must be kept consistent when the host-agent changes interface addresses or default routes.

### 1.6 tmpfs workspace `/run/ai-swg/` behaviour

| Mechanism | Docker Compose | Kubernetes |
|-----------|----------------|------------|
| Shared UDS + spool across proxy + AI | **Native:** tmpfs volume `ai_swg_run` mounted at `/run/ai-swg` in sidecar + classifier | **EmptyDir (memory):** per-pod isolated — **no cross-pod UDS** |
| Cross-workload spool | Same volume mount | Requires **hostPath** `/run/ai-swg` on both pods |
| Security posture | No host filesystem exposure | hostPath = host FS exposure; PSP/PSA restrictions needed |
| Alternative refactor | N/A (works today) | gRPC/TCP infer — code change, latency + complexity |
| Boot persistence | tmpfiles.d recreates dirs; compose volume on `up` | hostPath persists on node tmpfs; pod mount ordering matters |

**Observed implication:** The current DLP → Edge AI pipeline uses **file-backed spool + UDS** designed for a **shared mount namespace across co-scheduled containers**. Compose satisfies this in one merge file; K8s requires hostPath (security regression) or architectural change.

### 1.7 Operational parity with existing repo

| Item | Docker Compose | K8s |
|------|----------------|-----|
| Profiles shipped | `single`, `ha`, `ha-sp`, `edge-ai`, `ha-redundant` | None |
| `make production-gate` | Validates compose merges | Would need parallel manifest gate |
| Local lab = staging VM | Same `-f` file stack | Divergent YAML/Helm |
| Team familiarity | Current | Migration cost |

### 1.8 Decision inputs (for stakeholders — not a verdict)

Use this checklist to score internally:

1. **Is cross-container UDS + tmpfs spool mandatory without code change?** → Favours Compose or K8s+hostPath (with security review).
2. **Is 16 GiB RAM the floor?** → K3s baseline overhead matters more.
3. **Will you scale beyond one node within 12 months?** → K8s future value increases.
4. **Is netplan host-agent dual-NIC reconfiguration in production?** → Measure CNI route conflict risk on K8s pilot.
5. **Is sub-millisecond bridge overhead unacceptable?** → Evaluate Compose macvlan or K8s hostNetwork DaemonSet — both require config surgery.

---

## 2. Deployment manifests & RAM tiers (16–48 GiB)

### 2.1 Compose stack (backward compatible)

| File | Role |
|------|------|
| `docker-compose.yml` | Base HA/single profiles |
| `docker-compose.ai.yml` | Edge AI + GPU reservation |
| `docker-compose.vmware-staging.yml` | OOM/ulimit/tmpfs tuning |

Omit `docker-compose.vmware-staging.yml` → local lab unchanged.

### 2.2 RAM tier presets (`SWG_STAGING_RAM_GIB`)

| Tier | AI mem_limit | shm_size | tmpfs spool | sidecar (each) | mongo |
|------|--------------|----------|-------------|----------------|-------|
| **16** | 4g | 1g | 384m | 1536m | 1536m |
| **32** | 5g | 1536m | 512m | 1792m | 1792m |
| **48** | 6g | 2g | 768m | 2048m | 2048m |

Set in `.env`: `SWG_STAGING_RAM_GIB=16` — applied automatically by `deploy-vmware-staging.sh`.

### 2.3 OOM prioritization (staging overlay)

| Service | oom_score_adj | Effect under memory pressure |
|---------|---------------|------------------------------|
| haproxy | **-500** | Last to be killed |
| envoy-a/b | -400 | Protected data plane |
| sidecar-a/b | 0 | Neutral |
| redis | -200 | Slight protection |
| mongodb | +100 | Sacrificed before sidecar |
| **swg-ai-classifier** | **+500** | **First target** — protects HAProxy |

AI classifier uses `deploy.resources.reservations.devices` with `capabilities: [gpu]` — **no `--privileged`**.

---

## 3. Host provisioning & deploy scripts

### 3.1 `scripts/provision-appliance-host.sh`

Automates on clean Ubuntu 24.04 guest:

- `net.ipv4.ip_forward=1` + IPv6 forwarding (sysctl)
- System group `ai-swg-agent` + tmpfiles.d for `/run/ai-swg/`
- NVIDIA Container Toolkit → Docker runtime hook
- Docker + compose v2

### 3.2 `scripts/deploy-vmware-staging.sh`

Unified `{up|down|ps|config}` for staging profile merge.

---

## 4. Verification gates

| Gate | Command | Live stack? |
|------|---------|-------------|
| Staging compose | `./scripts/validate-vmware-staging-compose.sh` | No |
| Production gate | `make production-gate` | No |
| P0 live | `make p0-gate` | Yes |

---

## Related artifacts

| Artifact | Path |
|----------|------|
| Orchestration comparison (YAML) | `config/staging/orchestration-comparison.yaml` |
| Sizing manifest | `config/staging/sizing-manifest.yaml` |
| VMware .vmx snippet | `config/vmware/vmware-staging.vmx.snippet` |
| Dual-NIC netplan | `config/netplan/staging-dual-nic.yaml.example` |
| Staging compose overlay | `docker-compose.vmware-staging.yml` |
