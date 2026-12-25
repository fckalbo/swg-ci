import { endpointReader, item } from './item.js'

/** Computers stay under People & devices. This file is the computers agent's nav. */
export const computerItems = [
  // W4-H: helpdesk may open Computers (server endpoint_reader) for agent status / re-enrol.
  item('/computers', 'nav2.computers', 'Computers (Windows agent)', endpointReader),
]
