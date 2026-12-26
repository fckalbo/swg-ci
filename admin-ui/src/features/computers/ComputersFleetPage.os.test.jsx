// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import i18n from '@/i18n/index.js'
import { api } from '@/shared/lib/api.js'
import enComputers from '@/i18n/locales/en-US/computers.json'
import frComputers from '@/i18n/locales/fr-FR/computers.json'
import arComputers from '@/i18n/locales/ar-SA/computers.json'
import enOverview from '@/i18n/locales/en-US/overview.json'
import frOverview from '@/i18n/locales/fr-FR/overview.json'
import enSystem from '@/i18n/locales/en-US/system.json'
import frSystem from '@/i18n/locales/fr-FR/system.json'
import arSystem from '@/i18n/locales/ar-SA/system.json'
import arOverview from '@/i18n/locales/ar-SA/overview.json'
import ComputersFleetPage from './ComputersFleetPage.jsx'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'

// W7-LINUX parity row 24 / L7: the Computers list names each PC's operating system, as the PC
// reported it at enrolment. A PC with no reported OS says "Unknown"; nothing is guessed.

globalThis.IS_REACT_ACT_ENVIRONMENT = true

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({ isSuperadmin: false, isAdmin: true }),
}))

vi.mock('@/features/network/hooks/useNetworkCapabilities.js', () => ({
  useNetworkCapabilities: () => ({ data: { host_network_manageable: false }, isLoading: false }),
}))

vi.mock('./DownloadAgentButton.jsx', () => ({ default: () => <button type="button">Download agent</button> }))

const NOW = Date.now()
const row = (hostname, os) => ({
  device_id: `dev-${hostname}`,
  hostname,
  ...(os === undefined ? {} : { os }),
  status: 'active',
  proxy_ok: true,
  last_heartbeat: new Date(NOW).toISOString(),
})
const ROWS = [
  row('PC-WIN', 'windows'),
  row('PC-WIN11', 'Windows 11'),
  row('PC-LINUX', 'linux'),
  row('PC-MAC', 'darwin'),
  row('PC-BSD', 'freebsd'),
  row('PC-EMPTY', ''),
  row('PC-NONE', undefined),
]
// Round 6: the server's whole-view count per OS family (fleet_health.os_counts) for ROWS.
const ROWS_OS_COUNTS = { windows: 2, linux: 1, macos: 1, unknown: 3 }
let osCounts = ROWS_OS_COUNTS

vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: vi.fn(async (url, opts) => {
      if (url === '/admin/endpoints' && opts?.params?.status === 'archive') {
        return { data: { items: [], total: 0, status_total: 0, health: null } }
      }
      // Round 3: no macOS PC in this fleet; the server answers an empty page for ?os=macos.
      if (url === '/admin/endpoints' && opts?.params?.os === 'macos') {
        return { data: { items: [], total: 0, status_total: ROWS.length, health: null, os_counts: osCounts } }
      }
      if (url === '/admin/endpoints') {
        return {
          data: {
            items: ROWS,
            total: ROWS.length,
            status_total: ROWS.length,
            health: null,
            ...(osCounts === undefined ? {} : { os_counts: osCounts }),
          },
        }
      }
      return { data: {} }
    }),
    delete: vi.fn(),
    post: vi.fn(),
  },
}))

async function renderFleet() {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  await act(async () => {
    root.render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <MemoryRouter initialEntries={['/computers']}>
            <Routes>
              <Route path="/computers" element={<ComputersFleetPage />} />
            </Routes>
          </MemoryRouter>
        </ToastProvider>
      </QueryClientProvider>,
    )
  })
  await act(async () => {
    await new Promise((r) => setTimeout(r, 10))
  })
  return { container, cleanup: () => act(() => root.unmount()) }
}

/** The text of the OS cell of each row, by hostname, found through the column header. */
function osCells(container, header) {
  const heads = [...container.querySelectorAll('thead th')].map((th) => (th.textContent || '').trim())
  const idx = heads.indexOf(header)
  expect(idx, `no "${header}" column in ${JSON.stringify(heads)}`).toBeGreaterThanOrEqual(0)
  /** @type {Record<string, string>} */
  const out = {}
  for (const tr of container.querySelectorAll('tbody tr')) {
    const cells = tr.querySelectorAll('td')
    const host = (tr.querySelector('a')?.textContent || '').trim()
    if (host) out[host] = (cells[idx]?.textContent || '').trim()
  }
  return out
}

describe('ComputersFleetPage: operating system column (W7-LINUX)', () => {
  afterEach(async () => {
    document.body.innerHTML = ''
    vi.mocked(api.get).mockClear()
    await i18n.changeLanguage('en-US')
  })

  it('shows each PC’s OS, and "Unknown" when the PC reported none', async () => {
    await i18n.changeLanguage('en-US')
    const { container, cleanup } = await renderFleet()
    expect(osCells(container, 'Operating system')).toEqual({
      'PC-WIN': 'Windows',
      'PC-WIN11': 'Windows',
      'PC-LINUX': 'Linux',
      'PC-MAC': 'macOS',
      // Not a family the console knows: the reported value as is, never a guess.
      'PC-BSD': 'freebsd',
      'PC-EMPTY': 'Unknown',
      'PC-NONE': 'Unknown',
    })
    cleanup()
  })

  it('keeps the exact reported value on hover', async () => {
    await i18n.changeLanguage('en-US')
    const { container, cleanup } = await renderFleet()
    const tr = [...container.querySelectorAll('tbody tr')].find((r) => r.textContent.includes('PC-WIN11'))
    expect(tr.querySelector('[title="Windows 11"]')).toBeTruthy()
    cleanup()
  })

  it('is translated in French', async () => {
    await i18n.changeLanguage('fr-FR')
    const { container, cleanup } = await renderFleet()
    const cells = osCells(container, 'Système d’exploitation')
    expect(cells['PC-LINUX']).toBe('Linux')
    expect(cells['PC-NONE']).toBe('Inconnu')
    cleanup()
  })

  it('is translated in Arabic', async () => {
    await i18n.changeLanguage('ar-SA')
    const { container, cleanup } = await renderFleet()
    const cells = osCells(container, 'نظام التشغيل')
    expect(cells['PC-LINUX']).toBe('Linux')
    expect(cells['PC-NONE']).toBe('غير معروف')
    cleanup()
  })
})

// Round 2 (CTO): the filter runs on the server (GET /admin/endpoints?os=), over every PC.
const listCalls = () =>
  vi
    .mocked(api.get)
    .mock.calls.filter(([url, opts]) => url === '/admin/endpoints' && opts?.params?.limit !== 1 && !opts?.params?.q?.startsWith?.('dev-'))
    .map(([, opts]) => opts.params)

describe('ComputersFleetPage: operating system filter (W7-LINUX round 2)', () => {
  afterEach(async () => {
    document.body.innerHTML = ''
    vi.mocked(api.get).mockClear()
    await i18n.changeLanguage('en-US')
  })

  it('offers All, Windows, Linux, macOS and Other or unknown', async () => {
    await i18n.changeLanguage('en-US')
    const { container, cleanup } = await renderFleet()
    const group = container.querySelector('[role="radiogroup"][aria-label="Operating system"]')
    expect(group).toBeTruthy()
    const options = [...group.querySelectorAll('[role="radio"]')].map((b) => b.textContent.trim())
    expect(options).toEqual(['All', 'Windows', 'Linux', 'macOS', 'Other or unknown'])
    expect(group.querySelector('[aria-checked="true"]').textContent.trim()).toBe('All')
    cleanup()
  })

  it('sends no os parameter until a system is chosen, then the normalised value', async () => {
    await i18n.changeLanguage('en-US')
    const { container, cleanup } = await renderFleet()
    expect(listCalls().every((p) => !('os' in p))).toBe(true)
    const group = container.querySelector('[role="radiogroup"][aria-label="Operating system"]')
    const pick = async (label) => {
      const btn = [...group.querySelectorAll('[role="radio"]')].find((b) => b.textContent.trim() === label)
      await act(async () => {
        btn.click()
        await new Promise((r) => setTimeout(r, 10))
      })
      return listCalls().at(-1)
    }
    expect(await pick('Linux')).toMatchObject({ os: 'linux', skip: 0 })
    expect(await pick('macOS')).toMatchObject({ os: 'macos' })
    expect(await pick('Other or unknown')).toMatchObject({ os: 'unknown' })
    expect(await pick('Windows')).toMatchObject({ os: 'windows' })
    expect('os' in (await pick('All'))).toBe(false)
    cleanup()
  })

  it('is translated in French and Arabic', async () => {
    for (const [lng, label, other] of [
      ['fr-FR', 'Système d’exploitation', 'Autre ou inconnu'],
      ['ar-SA', 'نظام التشغيل', 'آخر أو غير معروف'],
    ]) {
      await i18n.changeLanguage(lng)
      const { container, cleanup } = await renderFleet()
      const group = container.querySelector(`[role="radiogroup"][aria-label="${label}"]`)
      expect(group, lng).toBeTruthy()
      expect(group.textContent, lng).toContain(other)
      cleanup()
      document.body.innerHTML = ''
    }
  })
})

describe('Computer drawer OS label (W7-LINUX round 2)', () => {
  it('says "Operating system", not "Windows", in en, fr and ar', () => {
    expect(enComputers.detail.os).toBe('Operating system')
    expect(frComputers.detail.os).toBe('Système d’exploitation')
    expect(arComputers.detail.os).toBe('نظام التشغيل')
  })
})

// Round 3 (CTO): an OS filter that matches nothing is not an empty fleet.
describe('ComputersFleetPage: OS filter with no match (W7-LINUX round 3)', () => {
  afterEach(async () => {
    document.body.innerHTML = ''
    vi.mocked(api.get).mockClear()
    await i18n.changeLanguage('en-US')
  })

  for (const [lng, label, title, yet] of [
    ['en-US', 'Operating system', 'No computers match this filter', 'No computers yet'],
    // fr "Aucun ordinateur" (empty fleet) is a prefix of the no-match title: the body tells them apart.
    ['fr-FR', 'Système d’exploitation', 'Aucun ordinateur ne correspond à ce filtre', null],
    ['ar-SA', 'نظام التشغيل', 'لا توجد حواسيب تطابق هذا المرشّح', null],
  ]) {
    it(`says "${title}", not the empty-fleet text (${lng})`, async () => {
      await i18n.changeLanguage(lng)
      const { container, cleanup } = await renderFleet()
      const group = container.querySelector(`[role="radiogroup"][aria-label="${label}"]`)
      const mac = [...group.querySelectorAll('[role="radio"]')].find((b) => b.textContent.trim() === 'macOS')
      await act(async () => {
        mac.click()
        await new Promise((r) => setTimeout(r, 10))
      })
      expect(container.textContent).toContain(title)
      if (yet) expect(container.textContent).not.toContain(yet)
      expect(container.textContent).not.toContain(i18n.t('computers:fleet.emptyBody'))
      cleanup()
    })
  }
})

describe('Notification category hint for PCs (W7-LINUX round 3)', () => {
  it('is OS-neutral in en and fr (overview and system) and correct Arabic in ar system', () => {
    for (const v of [enOverview, enSystem].map((f) => f.notifPrefs.catHint.devices)) expect(v).toBe('PCs not reporting')
    for (const v of [frOverview, frSystem].map((f) => f.notifPrefs.catHint.devices)) {
      expect(v).toBe('PC qui ne remontent plus')
    }
    expect(arSystem.notifPrefs.catHint.devices).toBe('حواسيب بلا إبلاغ')
  })

  it('is OS-neutral in ar overview too, with the same text as ar system (round 4)', () => {
    expect(arOverview.notifPrefs.catHint.devices).toBe('حواسيب بلا إبلاغ')
    expect(arOverview.notifPrefs.catHint.devices).not.toMatch(/Windows/)
  })
})

// Round 5 (CTO): the page heading and the empty fleet no longer say Windows only. They name no
// OS: the Linux agent download stays hidden until its release flag (agent.linuxNotAvailable).
describe('Computers subtitle and empty fleet text (W7-LINUX round 5)', () => {
  const cases = [
    ['en-US', enComputers, 'PCs with the Amastan agent. Each one keeps its web traffic on the gateway path and uses one licence seat.',
      'Generate an enrolment code and install the Amastan agent on the first PC.'],
    ['fr-FR', frComputers, 'PC avec l’agent Amastan. Chacun maintient son trafic web sur le chemin passerelle et utilise un siège de licence.',
      'Générez un code d’inscription et installez l’agent Amastan sur le premier PC.'],
    ['ar-SA', arComputers, 'حواسيب مع وكيل Amastan. يبقى مرور كل حاسوب عبر مسار البوابة، ويستخدم كل حاسوب مقعد ترخيص واحدًا.',
      'أنشئ رمز تسجيل وثبّت وكيل Amastan على أول حاسوب.'],
  ]
  for (const [lng, file, subtitle, emptyBody] of cases) {
    it(`is OS-neutral in ${lng}`, () => {
      expect(file.fleet.subtitle).toBe(subtitle)
      expect(file.fleet.emptyBody).toBe(emptyBody)
      expect(`${file.fleet.subtitle} ${file.fleet.emptyBody}`).not.toMatch(/Windows|Linux/)
    })
  }
})

// Round 6 (CTO honesty fix): All and Windows always show; Linux, macOS and "Other or unknown" only when at
// least one PC of the fleet reports that OS (the server's whole-view os_counts). No macOS agent exists, and
// the Linux agent is not offered everywhere: a button for a system no PC runs would suggest it is supported.
describe('ComputersFleetPage: OS filter buttons follow the fleet (W7-LINUX round 6)', () => {
  afterEach(async () => {
    document.body.innerHTML = ''
    vi.mocked(api.get).mockClear()
    osCounts = ROWS_OS_COUNTS
    await i18n.changeLanguage('en-US')
  })

  const buttons = (container) =>
    [...container.querySelectorAll('[role="radiogroup"][aria-label="Operating system"] [role="radio"]')].map((b) =>
      b.textContent.trim(),
    )

  it('a Windows-only fleet shows All and Windows, no Linux, macOS or Other button', async () => {
    // A Linux or macOS button on a Windows-only fleet would suggest agents we do not ship for them.
    osCounts = { windows: 3, linux: 0, macos: 0, unknown: 0 }
    const { container, cleanup } = await renderFleet()
    expect(buttons(container)).toEqual(['All', 'Windows'])
    cleanup()
  })

  it('a fleet with a Linux PC adds Linux, still no macOS or Other button', async () => {
    // Without the Linux button a customer cannot list the Linux PCs that do report.
    osCounts = { windows: 2, linux: 1, macos: 0, unknown: 0 }
    const { container, cleanup } = await renderFleet()
    expect(buttons(container)).toEqual(['All', 'Windows', 'Linux'])
    cleanup()
  })

  it('with no counts from the server, only All and Windows show (nothing guessed)', async () => {
    // An older or failing server must not make the page invent OS buttons.
    osCounts = undefined
    const { container, cleanup } = await renderFleet()
    expect(buttons(container)).toEqual(['All', 'Windows'])
    cleanup()
  })
})
