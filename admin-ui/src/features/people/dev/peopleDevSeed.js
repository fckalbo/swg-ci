/** DEV-only QueryClient seed data for People screenshots (no production use). */

export const PEOPLE_DEV_QUERY_SEED = [
  [
    ['admin', 'identity', 'ldap'],
    {
      configured: true,
      status: 'Connected',
      last_sync: '2026-11-09T12:00:00Z',
      lastSyncOk: true,
      keycloakAdminOk: true,
      tls: { scheme: 'ldaps', lab_plaintext: false },
      honesty: 'Directory federation for console login awareness — not enterprise SSO.',
    },
  ],
  [
    ['admin', 'directory', 'sync-status'],
    {
      last_sync: '2026-11-09T11:30:00Z',
      users_count: 128,
      computers_count: 42,
      groups_synced: 19,
      in_progress: false,
    },
  ],
  [
    ['admin', 'access', 'groups'],
    {
      ad_groups: [{ sid: 'S-1', cn: 'Operators', member_count: 12 }],
      local_groups: [{ group_id: 'g1', name: 'Lab local', members_users: ['ops@corp.example'] }],
      keycloak_groups: [],
      flags: { ff_access_keycloak_groups: false },
    },
  ],
  [
    ['admin', 'users'],
    {
      users: [{ username: 'superadmin', roles: ['superadmin'], created_at: '2026-01-01T00:00:00Z', added_by: 'bootstrap' }],
    },
  ],
]
