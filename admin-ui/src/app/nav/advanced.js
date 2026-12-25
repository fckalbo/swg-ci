import { INTERNAL_MODULE } from '../editionModules.js'
import { admin, item } from './item.js'

/**
 * Hidden until the signed-in person turns on Advanced tools (X01).
 * Each item keeps the role gate it had in the old menu. Honesty gates, optional packs and sites
 * are engineer / multi-site tools: hidden on the Lite and Community editions.
 */
export const advancedItems = [
  item('/advanced/honesty', 'nav2.honesty', 'Honesty gates', admin, { advanced: true, module: INTERNAL_MODULE }),
  item('/advanced/scripts', 'nav2.scripts', 'Scripts', (a) => a.isSuperadmin, { advanced: true }),
  item('/advanced/intel', 'nav2.intel', 'Threat intel feeds', admin, { advanced: true }),
  item('/advanced/proxy-compliance', 'nav2.proxyCompliance', 'Proxy compliance', admin, { advanced: true }),
  item('/advanced/packs', 'nav2.optionalPacks', 'Optional packs', admin, { advanced: true, module: INTERNAL_MODULE }),
  item('/advanced/sites', 'nav2.sites', 'Sites', admin, { advanced: true, module: INTERNAL_MODULE }),
  item('/advanced/runbooks', 'nav2.runbooks', 'Runbooks', (a) => a.isAdmin || a.canAuditRead, { advanced: true }),
]
