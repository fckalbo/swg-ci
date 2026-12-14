// @vitest-environment happy-dom
import { afterEach, describe, expect, it, vi } from 'vitest'

const { get } = vi.hoisted(() => ({ get: vi.fn() }))
vi.mock('@/shared/lib/api.js', () => ({ api: { get } }))
import { downloadBlob } from './download.js'

describe('downloadBlob', () => {
  afterEach(() => vi.restoreAllMocks())

  it('fetches a blob through the client and saves it under the given name', async () => {
    get.mockResolvedValue({ data: new Blob(['bytes']) })
    const urls = []
    URL.createObjectURL = vi.fn(() => 'blob:x')
    URL.revokeObjectURL = vi.fn()
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function () { urls.push([this.href, this.download]) })
    await downloadBlob('/api/v1/ai-guard/drill/runs/r1/report.sig', 'report.sig')
    expect(get).toHaveBeenCalledWith('/api/v1/ai-guard/drill/runs/r1/report.sig', { responseType: 'blob' })
    expect(click).toHaveBeenCalledTimes(1)
    expect(urls[0][1]).toBe('report.sig')
    expect(urls[0][0]).toBe('blob:x')
    expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:x')
  })
})
