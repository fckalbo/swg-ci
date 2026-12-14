# Kubernetes manifests (template)

These manifests are **scaffolding only**. Placeholder values such as `change-me` and
`change-me-in-vault` are intentional — replace them with secrets from your vault or
`Secret`/`ExternalSecrets` operator before applying to a cluster.

| File | Placeholders |
|------|----------------|
| `kustomization.yaml` | `GOBLIN_HOP_*` demo credentials |
| `database-statefulset.yaml` | `MONGO_INITDB_ROOT_PASSWORD` |

Do not commit real production credentials to this directory.
