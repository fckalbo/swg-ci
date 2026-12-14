import { advancedItems } from './advanced.js'
import { appsSection } from './apps.js'
import { computerItems } from './computers.js'
import { investigateSection } from './investigate.js'
import { overviewSection } from './overview.js'
import { adminsItem, directoryItem, groupsItem } from './people.js'
import { protectSection } from './protect.js'
import { reportsSection } from './reports.js'
import { systemItems, systemSection } from './system.js'

/** Seven rail sections. Advanced tools hang under System and stay out of this list. */
export const NAV_SECTIONS = [
  overviewSection,
  protectSection,
  {
    id: 'people',
    labelKey: 'nav2.people',
    fallback: 'People & devices',
    icon: 'people',
    items: [directoryItem, groupsItem, ...computerItems, adminsItem],
  },
  appsSection,
  investigateSection,
  reportsSection,
  {
    ...systemSection,
    items: [...systemItems, ...advancedItems],
  },
]
