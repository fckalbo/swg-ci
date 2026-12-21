// @vitest-environment happy-dom
import { QueryClient } from '@tanstack/react-query'
import { act } from 'react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { mountForTest, settle } from '@/shared/lib/mountForTest.jsx'

vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: vi.fn(async () => ({ data: {} })),
    post: vi.fn(async () => ({ data: {} })),
    delete: vi.fn(async () => ({ data: {} })),
  },
}))

const { api } = await import('@/shared/lib/api.js')
const { INBOX_KEY, inboxKeys, useInboxActions } = await import('./useInbox.js')

afterEach(() => {
  document.body.innerHTML = ''
})

describe('useInbox: one query-key family (spec §8, flicker regression)', () => {
  it('summary, list and item keys all start with ["inbox"]', () => {
    expect(INBOX_KEY).toEqual(['inbox'])
    expect(inboxKeys.summary().slice(0, 1)).toEqual(['inbox'])
    expect(inboxKeys.list('open,acknowledged').slice(0, 1)).toEqual(['inbox'])
    expect(inboxKeys.list('resolved')).not.toEqual(inboxKeys.list('open,acknowledged'))
  })

  it('acknowledge invalidates both the summary and the list', async () => {
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    client.setQueryData(inboxKeys.summary(), { available: true })
    client.setQueryData(inboxKeys.list('open,acknowledged'), { items: [] })
    /** @type {ReturnType<typeof useInboxActions> | null} */
    let actions = null
    function Probe() {
      actions = useInboxActions()
      return null
    }
    const m = await mountForTest(<Probe />, { client })
    await act(async () => {
      await actions.ack('c1')
    })
    await settle()
    expect(vi.mocked(api.post)).toHaveBeenCalledWith('/admin/notifications/inbox/c1/ack')
    expect(client.getQueryState(inboxKeys.summary()).isInvalidated).toBe(true)
    expect(client.getQueryState(inboxKeys.list('open,acknowledged')).isInvalidated).toBe(true)
    await m.unmount()
  })

  it('maps every personal and admin action to the W8C-1 routes', async () => {
    const client = new QueryClient()
    let actions = null
    function Probe() {
      actions = useInboxActions()
      return null
    }
    const m = await mountForTest(<Probe />, { client })
    vi.mocked(api.post).mockClear()
    await act(async () => {
      await actions.markRead('a/b')
      await actions.markUnread('a/b')
      await actions.markAllRead()
      await actions.snooze('a/b', '1d')
      await actions.close('a/b', 'fixed')
    })
    expect(vi.mocked(api.post).mock.calls).toEqual([
      ['/admin/notifications/inbox/a%2Fb/read'],
      ['/admin/notifications/inbox/a%2Fb/unread'],
      ['/admin/notifications/inbox/read-all'],
      ['/admin/notifications/inbox/a%2Fb/snooze', { for: '1d' }],
      ['/admin/notifications/inbox/a%2Fb/close', { reason: 'fixed' }],
    ])
    await m.unmount()
  })
})
