import { beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * W9-5 review (P4, 799d052c): addChatChannel takes the channel form object only. No caller passes a
 * bare link string any more, so a string is refused before any request instead of being wrapped.
 */
vi.mock('@/shared/lib/api.js', () => ({
  api: { post: vi.fn(async (url, body) => ({ data: { url, body } })) },
}))

const { api } = await import('@/shared/lib/api.js')
const { addChatChannel } = await import('./adminApi.js')

beforeEach(() => vi.mocked(api.post).mockClear())

describe('addChatChannel', () => {
  it('posts the form object as it is', async () => {
    const form = { type: 'webhook', url: 'https://chat.example.com/hooks/alerts' }
    await addChatChannel(form)
    expect(vi.mocked(api.post).mock.calls).toEqual([['/admin/mail/chat', form]])
  })

  it.each([['jsons://chat.example.com/hooks/alerts'], [null], [undefined], [['https://chat.example.com/x']]])(
    'refuses %j before any request',
    async (bad) => {
      await expect(addChatChannel(bad)).rejects.toThrow(TypeError)
      expect(vi.mocked(api.post)).not.toHaveBeenCalled()
    },
  )
})
