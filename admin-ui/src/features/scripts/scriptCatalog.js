/** Repo script inventory for the admin Scripts page (reference + runnable hints). */

export const HA_COMPOSE =
  'docker compose -p swg-project -f docker-compose.yml --profile ha'

/** @typedef {'runnable' | 'pilot' | 'policy' | 'identity' | 'observability' | 'stack' | 'ml' | 'certs' | 'rbi' | 'container'} ScriptCategory */

/** @type {{ id: ScriptCategory, label: string }[]} */
export const SCRIPT_CATEGORIES = [
  { id: 'runnable', label: 'Runnable (API)' },
  { id: 'pilot', label: 'Pilot & demo' },
  { id: 'policy', label: 'Policy & blocklists' },
  { id: 'identity', label: 'Identity & LDAP' },
  { id: 'observability', label: 'Observability' },
  { id: 'stack', label: 'Stack & health' },
  { id: 'ml', label: 'ML & vectors' },
  { id: 'certs', label: 'TLS & certs' },
  { id: 'rbi', label: 'Remote browser' },
  { id: 'container', label: 'Container entrypoints' },
]

/**
 * @typedef {Object} ScriptCatalogEntry
 * @property {string} name
 * @property {ScriptCategory} category
 * @property {'python' | 'shell'} kind
 * @property {string} description
 * @property {boolean} [runnableApi] Registered in sidecar SCRIPT_REGISTRY
 * @property {string} [example] Example CLI from repo root
 * @property {string} [updated] Human note on compose/stack alignment
 */

/** Break-glass only — shown when the sidecar reports it allowed (V-04). */
export const GENERATE_JWT_ENTRY = {
  name: 'generate_jwt',
  category: 'runnable',
  kind: 'python',
  runnableApi: true,
  description: 'Mint RS256/ES256 JWT for classify and admin API (lab tokens).',
  example: 'python3 scripts/identity/generate_jwt.py --sub ops --tenant_id global --roles admin,auditor',
  updated: 'Current',
}

/** @type {ScriptCatalogEntry[]} */
export const SCRIPT_CATALOG = [
  {
    name: 'cert_generator',
    category: 'runnable',
    kind: 'python',
    runnableApi: true,
    description: 'Generate or renew local CA + leaf certs for Envoy MITM.',
    example: 'python3 scripts/runtime/cert_generator.py swg.local',
    updated: 'Current',
  },
  {
    name: 'seed_milvus',
    category: 'runnable',
    kind: 'python',
    runnableApi: true,
    description: 'Seed Milvus phishing embeddings (OpenPhish).',
    example: 'python3 scripts/ops/seed_milvus.py',
    updated: 'Current',
  },
  {
    name: 'retrain_edge',
    category: 'runnable',
    kind: 'python',
    runnableApi: true,
    description: 'Fine-tune edge model from Mongo feedback and reload Triton.',
    example: 'python3 scripts/ml/retrain_edge.py',
    updated: 'Current',
  },
  {
    name: 'download_deberta',
    category: 'runnable',
    kind: 'python',
    runnableApi: true,
    description: 'Download DeBERTa weights into models/heavy_ai for Triton.',
    example: 'python3 scripts/ml/download_deberta.py',
    updated: 'Current',
  },
  {
    name: 'test_similarity',
    category: 'runnable',
    kind: 'python',
    runnableApi: true,
    description: 'Milvus similarity smoke test.',
    example: 'python3 scripts/ml/test_similarity.py',
    updated: 'Current',
  },
  {
    name: 'demo-walkthrough',
    category: 'pilot',
    kind: 'shell',
    description: 'Interactive HA stack demo (health, classify, block page).',
    example: 'bash scripts/ops/demo-walkthrough.sh',
    updated: 'Unified compose + :8010 sidecar',
  },
  {
    name: 'demo_pilot_traffic',
    category: 'pilot',
    kind: 'shell',
    description: 'Generate allow/block/RBI traffic for Grafana pilot dashboards.',
    example: 'bash scripts/ops/demo_pilot_traffic.sh',
    updated: 'New — HAProxy :80 + sidecar :8010',
  },
  {
    name: 'trace_validation',
    category: 'pilot',
    kind: 'shell',
    description: 'Send traced HTTP via HAProxy and verify spans in Tempo.',
    example: 'bash scripts/ops/trace_validation.sh',
    updated: 'Unified compose',
  },
  {
    name: 'import_hosts_blocklist',
    category: 'policy',
    kind: 'python',
    description: 'Import StevenBlack hosts file into Redis blocklist (docker exec).',
    example: `python3 scripts/ops/import_hosts_blocklist.py --compose-file docker-compose.yml`,
    updated: 'Unified compose --profile ha',
  },
  {
    name: 'load_verification_policy_lists',
    category: 'policy',
    kind: 'python',
    description: 'Load verification whitelist/blocklist domain files into Redis.',
    example: 'python3 scripts/ops/load_verification_policy_lists.py',
    updated: 'Unified compose --profile ha',
  },
  {
    name: 'verify_blocklist_blocks',
    category: 'policy',
    kind: 'python',
    description: 'E2E: ensure a domain on blocklist returns block via proxy.',
    example: 'python3 scripts/archive/delivery-audit/verify_blocklist_blocks.py',
    updated: 'Unified compose --profile ha',
  },
  {
    name: 'verify_blocklist_top1000',
    category: 'policy',
    kind: 'python',
    description: 'Load top-1000 blocklist sample and spot-check blocks.',
    example: 'python3 scripts/archive/delivery-audit/verify_blocklist_top1000.py',
    updated: 'Unified compose --profile ha',
  },
  {
    name: 'keycloak_configure_ai_swg',
    category: 'identity',
    kind: 'python',
    description: 'Bootstrap Keycloak realm ai-swg, admin-ui client, test user.',
    example: 'KEYCLOAK_URL=http://127.0.0.1:8090 python3 scripts/identity/keycloak_configure_ai_swg.py',
    updated: 'Default Keycloak :8090 (unified compose)',
  },
  {
    name: 'seed_ldap',
    category: 'identity',
    kind: 'shell',
    description: 'Seed OpenLDAP directory for federation demos.',
    example: 'bash scripts/seed_ldap.sh',
    updated: 'Unified compose --profile ha',
  },
  {
    name: 'set_admin_password',
    category: 'identity',
    kind: 'python',
    description: 'Set bcrypt password for Mongo admin_users (local login).',
    example: 'python3 scripts/identity/set_admin_password.py --username admin',
    updated: 'Current',
  },
  {
    name: 'health-check',
    category: 'stack',
    kind: 'shell',
    description: 'Probe sidecar, Envoy, Prometheus, Grafana, Keycloak, etc.',
    example: 'bash scripts/ops/health-check.sh',
    updated: 'Checks :8010 and :8000 sidecars',
  },
  {
    name: 'verify-stack',
    category: 'stack',
    kind: 'shell',
    description: 'Full smoke: compose config, health-check, pytest, admin-ui build.',
    example: 'bash scripts/ops/verify-stack.sh',
    updated: 'Unified compose --profile ha',
  },
  {
    name: 'compose-teardown',
    category: 'stack',
    kind: 'shell',
    description: 'Tear down single + HA profiles with --remove-orphans.',
    example: 'bash scripts/ops/compose-teardown.sh',
    updated: 'Unified compose both profiles',
  },
  {
    name: 'export-logs',
    category: 'stack',
    kind: 'shell',
    description: 'Export container logs for support bundles.',
    example: 'bash scripts/ops/export-logs.sh',
    updated: 'Unified compose --profile ha',
  },
  {
    name: 'install_docker_engine_ubuntu',
    category: 'stack',
    kind: 'shell',
    description: 'Install Docker CE + compose plugin on Ubuntu.',
    example: 'sudo bash scripts/host/install_docker_engine_ubuntu.sh',
    updated: 'Current',
  },
  {
    name: 'check_docker_daemon',
    category: 'stack',
    kind: 'shell',
    description: 'Verify dockerd is running and responsive.',
    example: 'bash scripts/host/check_docker_daemon.sh',
    updated: 'Current',
  },
  {
    name: 'verify_win11_rbi_evidence',
    category: 'rbi',
    kind: 'shell',
    description: 'Collect evidence that Windows users can open a safe browser session.',
    example: 'bash scripts/appliance/verify-win11-rbi-evidence.sh',
    updated: 'Goblin engine on data :4443',
  },
  {
    name: 'measure_rbi_session_cost',
    category: 'rbi',
    kind: 'shell',
    description: 'Measure RAM and slot usage for concurrent safe browser sessions.',
    example: 'bash scripts/appliance/measure-rbi-session-cost.sh',
    updated: 'Current',
  },
  {
    name: 'url_throughput_test',
    category: 'observability',
    kind: 'python',
    description: 'Synthetic URL throughput / classify probe.',
    example: 'python3 scripts/load-test/url_throughput_test.py',
    updated: 'Current',
  },
  {
    name: 'cert_rotation_daemon',
    category: 'certs',
    kind: 'python',
    description: 'Long-running cert rotation worker (swg-cert-rotator service).',
    example: '# Runs as compose service, not one-shot',
    updated: 'Current',
  },
  {
    name: 'cert_rotation_lib',
    category: 'certs',
    kind: 'python',
    description: 'Shared library for cert_rotation_daemon.',
    example: '# Import only',
    updated: 'Current',
  },
  {
    name: 'triton_entrypoint',
    category: 'container',
    kind: 'shell',
    description: 'Triton container entry: wait for health, load models.',
    example: '# Used by triton service CMD',
    updated: 'Current',
  },
]

/**
 * @param {string} q
 * @param {ScriptCategory | 'all'} category
 */
export function filterCatalog(q, category) {
  const needle = q.trim().toLowerCase()
  return SCRIPT_CATALOG.filter((s) => {
    if (category !== 'all' && s.category !== category) return false
    if (!needle) return true
    return (
      s.name.toLowerCase().includes(needle) ||
      s.description.toLowerCase().includes(needle) ||
      (s.example || '').toLowerCase().includes(needle)
    )
  })
}
