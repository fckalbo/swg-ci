import { useQueries } from '@tanstack/react-query'
import { formatTileValue } from './formatTileValue.js'
import { fetcherForRoute } from './tileFetchers.js'

/**
 * @param {{
 *   tiles: import('./catalog.js').RoleTileDef[],
 *   refetchIntervalMs: number | false,
 *   t: (key: string, opts?: Record<string, unknown>) => string,
 *   layout?: string | null,
 * }} args
 */
export function useRoleViewData({ tiles, refetchIntervalMs, t, layout = null }) {
  const measured = tiles.filter((tile) => tile.api && fetcherForRoute(tile.api.route))
  const queries = useQueries({
    queries: measured.map((tile) => ({
      queryKey: ['role-view', tile.id, tile.api.route],
      queryFn: fetcherForRoute(tile.api.route),
      refetchInterval: refetchIntervalMs === false ? false : refetchIntervalMs,
      retry: false,
    })),
  })

  /** @type {Record<string, { loading: boolean, error: boolean, value: string | null, notMeasured: boolean }>} */
  const byId = {}
  for (const tile of tiles) {
    if (tile.notMeasured || !tile.api) {
      byId[tile.id] = { loading: false, error: false, value: null, notMeasured: true }
      continue
    }
    const idx = measured.findIndex((m) => m.id === tile.id)
    if (idx < 0) {
      byId[tile.id] = { loading: false, error: false, value: null, notMeasured: true }
      continue
    }
    const q = queries[idx]
    byId[tile.id] = {
      loading: q.isPending,
      error: q.isError,
      value: q.isSuccess ? formatTileValue(tile.id, q.data, t, { layout }) : null,
      notMeasured: false,
    }
  }
  return byId
}
