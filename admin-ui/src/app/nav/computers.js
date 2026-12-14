import { item } from './item.js'

/** Computers stay under People & devices. This file is the computers agent's nav. */
export const computerItems = [
  item('/computers', 'nav2.computers', 'Computers', (a) => a.isAdmin),
]
