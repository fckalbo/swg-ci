import { admin, item } from './item.js'

export const appsItems = [
  item('/apps/internal', 'nav2.internalApps', 'Internal apps', admin, { module: 'ztna' }),
  item('/apps/cloud', 'nav2.cloudApps', 'Cloud apps', admin, { module: 'casb' }),
  item('/apps/who-can-reach-what', 'nav2.whoCanReach', 'Who can reach what', admin, { module: 'ztna' }),
  item('/apps/cloud-rules', 'nav2.cloudRules', 'Cloud app rules', admin, { module: 'casb' }),
  item('/apps/physical-access', 'nav2.physicalAccess', 'Physical access', admin, { badge: 'coming' }),
]

export const appsSection = {
  id: 'apps',
  labelKey: 'nav2.apps',
  fallback: 'App access',
  icon: 'apps',
  items: appsItems,
}
