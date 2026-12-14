/**
 * P04: wait until a live device_id appears that was not in the fleet when the code was issued.
 * @param {unknown[] | undefined} liveItems
 * @param {Set<string> | null | undefined} baselineIds
 */
export function enrollWaitlistState(liveItems, baselineIds) {
  if (baselineIds == null || !(baselineIds instanceof Set)) {
    return { waiting: true, newCount: 0, newIds: [] }
  }
  const baseline = baselineIds
  const items = Array.isArray(liveItems) ? liveItems : []
  const newIds = []
  for (const row of items) {
    const id = row?.device_id
    if (id && !baseline.has(id)) newIds.push(String(id))
  }
  return {
    waiting: newIds.length === 0,
    newCount: newIds.length,
    newIds,
  }
}
