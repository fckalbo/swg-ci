# Documentation archive

Historical material kept for reference. **Do not use for the current KVM lab appliance.**

| Folder | Contents |
|--------|----------|
| `audits/` | Code reviews, reaudits, persona tests, performance reports |
| `agent-handoffs/` | AI agent handoff packets (2026-05/06) |
| `planning/` | Roadmaps, TODO snapshots, production fix plans |
| `deprecated-stacks/` | `eval`, `ha`+`ha-sp` triple-profile, old architecture diagrams |
| `html-mirrors/` | Generated HTML copies of Markdown docs |
| `docsV2-superseded/` | Retired docsV2 root files (audits, handoffs, eval architecture) |
| `explanations-legacy/` | Old step-by-step guides (replaced by lab-classify + RUNBOOK) |
| `delivery-artifacts/` | HTML UAT reports and screenshot audits |
| `staging-playbooks/` | VMware/QEMU staging playbooks |
| `root-duplicates/` | Duplicate PHASE-*.md and audit files from repo root |

## Current canonical docs

See [../README.md](../README.md) and [../../docsV2/lab-classify-optimization/README.md](../../docsV2/lab-classify-optimization/README.md).

**Deploy today:**

```bash
./scripts/appliance/deploy-lab-appliance-ha.sh   # profile appliance
```
