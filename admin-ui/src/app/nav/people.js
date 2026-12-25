import { item, policy } from './item.js'

/** Directory, groups and admins. Computers are owned by nav/computers.js. */
export const directoryItem = item('/directory', 'nav2.directoryPlain', 'Directory', (a) => a.isAdmin || policy(a))
export const groupsItem = item('/groups', 'nav2.groups', 'Groups', (a) => a.isAdmin)
export const adminsItem = item('/admins', 'nav2.admins', 'Admin users', (a) => a.isSuperadmin)

export const peopleItems = [directoryItem, groupsItem, adminsItem]
