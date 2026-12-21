import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useMemo } from 'react'
import { api } from '@/shared/lib/api.js'

/**
 * One query-key family for the W8C-1 inbox (spec §8): the bell, the bell panel and the dashboard
 * "Alerts open" widget read the same keys, and every action invalidates ['inbox'].
 */
export const INBOX_KEY = /** @type {const} */ (['inbox'])

export const inboxKeys = {
  summary: () => /** @type {const} */ (['inbox', 'summary']),
  /** @param {string} state comma list (open, acknowledged, resolved) */
  list: (state) => /** @type {const} */ (['inbox', 'list', { state }]),
}

const BASE = '/admin/notifications/inbox'
/** @param {string} id */
const itemUrl = (id) => `${BASE}/${encodeURIComponent(id)}`

export async function getInboxSummary() {
  return (await api.get(`${BASE}/summary`)).data
}

/** @param {string} state */
export async function getInboxList(state) {
  return (await api.get(BASE, { params: { state } })).data
}

/** Summary poll: 30 s, paused in the background (react-query default), never while disabled. */
export function useInboxSummary({ enabled = true } = {}) {
  return useQuery({
    queryKey: inboxKeys.summary(),
    queryFn: getInboxSummary,
    enabled,
    staleTime: 10_000,
    refetchInterval: enabled ? 30_000 : false,
    refetchOnWindowFocus: true,
    retry: false,
  })
}

/** The list loads only while the panel is open. */
export function useInboxList({ enabled = false, state = 'open,acknowledged' } = {}) {
  return useQuery({
    queryKey: inboxKeys.list(state),
    queryFn: () => getInboxList(state),
    enabled,
    staleTime: 10_000,
    refetchInterval: enabled ? 30_000 : false,
    retry: false,
  })
}

/**
 * Personal (read, unread, snooze) and admin (acknowledge, close) actions. The server decides who
 * may do what; each call refreshes the whole ['inbox'] family.
 */
export function useInboxActions() {
  const qc = useQueryClient()
  return useMemo(() => {
    /** @template T @param {() => Promise<T>} fn */
    const run = async (fn) => {
      try {
        return await fn()
      } finally {
        await qc.invalidateQueries({ queryKey: INBOX_KEY })
      }
    }
    return {
      /** @param {string} id */
      markRead: (id) => run(async () => (await api.post(`${itemUrl(id)}/read`)).data),
      /** @param {string} id */
      markUnread: (id) => run(async () => (await api.post(`${itemUrl(id)}/unread`)).data),
      markAllRead: () => run(async () => (await api.post(`${BASE}/read-all`)).data),
      /** @param {string} id @param {'1h' | '1d'} duration */
      snooze: (id, duration) => run(async () => (await api.post(`${itemUrl(id)}/snooze`, { for: duration })).data),
      /** @param {string} id */
      unsnooze: (id) => run(async () => (await api.delete(`${itemUrl(id)}/snooze`)).data),
      /** @param {string} id */
      ack: (id) => run(async () => (await api.post(`${itemUrl(id)}/ack`)).data),
      /** @param {string} id @param {string} reason */
      close: (id, reason) => run(async () => (await api.post(`${itemUrl(id)}/close`, { reason })).data),
    }
  }, [qc])
}
