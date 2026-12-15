import { describe, expect, it } from 'vitest'
import { diskUsageView, toGigabytes } from './diskUsageView.js'

const GIB = 1024 ** 3

describe('diskUsageView', () => {
  it('lists each host volume with its own percent and the fullest alert', () => {
    const v = diskUsageView({
      source: 'host',
      used_percent: 92,
      alert: 'crit',
      alert_volume: '/var',
      volumes: [
        { name: 'root', mount: '/', used_bytes: 3 * GIB, total_bytes: 10 * GIB, used_percent: 30 },
        { name: 'var', mount: '/var', used_bytes: 22 * GIB, total_bytes: 24 * GIB, used_percent: 92, alert: 'crit' },
        { name: 'docker', mount: '/var/lib/docker', used_bytes: 0, total_bytes: 29.5 * GIB, used_percent: 0 },
      ],
      by_category: { images: 9 },
      grow: { running: false, error: 'lvextend: no free extents' },
    })
    expect(v.unknown).toBe(false)
    expect(v.percent).toBe(92)
    expect(v.alert).toBe('crit')
    expect(v.alertVolume).toBe('/var')
    expect(v.volumes.map((x) => [x.name, x.mount, x.percent, x.alert])).toEqual([
      ['root', '/', 30, ''],
      ['var', '/var', 92, 'crit'],
      ['docker', '/var/lib/docker', 0, ''],
    ])
    expect(v.volumes[1].usedGb).toBe(22)
    expect(v.volumes[2].totalGb).toBe(29.5)
    expect(v.growError).toBe('lvextend: no free extents')
  })

  it('treats no measured volume as unknown, never 0% healthy', () => {
    expect(diskUsageView({ source: 'host', alert: 'unknown', volumes: [] }).unknown).toBe(true)
    expect(diskUsageView({ used_percent: 0 }).unknown).toBe(true)
    expect(diskUsageView(undefined).unknown).toBe(true)
  })

  it('shows the first category walk as pending and a running grow without an old error', () => {
    const v = diskUsageView({
      volumes: [{ name: 'root', mount: '/', used_percent: 10 }],
      categories_pending: true,
      grow: { running: true, error: 'old' },
    })
    expect(v.categoriesPending).toBe(true)
    expect(v.growRunning).toBe(true)
    expect(v.growError).toBe('')
  })

  it('converts bytes to gigabytes and refuses junk', () => {
    expect(toGigabytes(1.5 * GIB)).toBe(1.5)
    expect(toGigabytes(-1)).toBe(null)
    expect(toGigabytes('x')).toBe(null)
  })
})
