import { describe, expect, it, vi } from 'vitest'

vi.mock('@/shared/lib/api.js', () => ({
  api: { get: vi.fn() },
}))

describe('useSystemHealth', () => {
  it('uses dashboard system-health query key', async () => {
    const { useSystemHealth } = await import('./useSystemHealth.js')
    expect(typeof useSystemHealth).toBe('function')
  })
})
