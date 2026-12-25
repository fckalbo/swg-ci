// @vitest-environment happy-dom
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import process from 'node:process'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { mountForTest } from '@/shared/lib/mountForTest.jsx'
import { KpiTile } from '@/components/KpiTile.jsx'
import HealthStripItem from '@/features/dashboard/HealthStripItem.jsx'
import { CatalogCard } from '@/features/dashboard/WidgetCatalog.jsx'
import BellPanel from '@/features/alerts/bell/BellPanel.jsx'
import ShellSearch from '@/app/ShellSearch.jsx'
import { Chip } from './Chip.jsx'
import { FilterChip } from './FilterChip.jsx'
import { Segmented } from './Segmented.jsx'

/**
 * W8 §11.6 design fixes on the shared components (spec §2.3 items 2 and 6, RT3, RT8, the green rule).
 * Colours are tokens only: the contrast of each token pair is checked in src/designTokens.w8.test.js.
 */

vi.mock('@/shared/lib/api.js', () => ({ api: { get: vi.fn(async () => ({ data: {} })) } }))

afterEach(() => {
  document.body.innerHTML = ''
})

// happy-dom gives import.meta.url a non-file scheme: read sources from the admin-ui folder (vitest cwd).
const SRC = join(process.cwd(), 'src')
const html = (node) => renderToStaticMarkup(node)
const classOf = (markup, attr) => {
  const m = markup.match(new RegExp(`<[^>]*${attr}[^>]*class="([^"]*)"|<[^>]*class="([^"]*)"[^>]*${attr}`))
  return m ? m[1] || m[2] : ''
}

describe('D3: selected chip, filter and segment are pale petrol with a 1 px petrol edge', () => {
  it('FilterChip selected uses the chip-selected tokens and the edge; idle keeps the neutral edge', () => {
    const on = classOf(html(<FilterChip selected>All</FilterChip>), 'aria-pressed="true"')
    expect(on).toContain('bg-[var(--chip-selected-bg)]')
    expect(on).toContain('text-[var(--chip-selected-fg)]')
    expect(on).toContain('border-[var(--chip-selected-edge)]')
    expect(on).toMatch(/(^|\s)border(\s|$)/)
    const off = classOf(html(<FilterChip>Idle</FilterChip>), 'aria-pressed="false"')
    expect(off).toContain('border-seam-strong')
    expect(off).not.toContain('chip-selected')
  })

  it('Segmented: the checked option is pale petrol with petrol text and edge, not a raised white segment', () => {
    const markup = html(
      <Segmented
        label="Range"
        value="24h"
        onChange={() => {}}
        options={[
          { value: '24h', label: '24 h' },
          { value: '7d', label: '7 d' },
        ]}
      />,
    )
    const on = classOf(markup, 'aria-checked="true"')
    expect(on).toContain('bg-[var(--chip-selected-bg)]')
    expect(on).toContain('text-[var(--chip-selected-fg)]')
    expect(on).toContain('border-[var(--chip-selected-edge)]')
    expect(on).not.toContain('shadow-[var(--shadow-segment)]')
    const off = classOf(markup, 'aria-checked="false"')
    expect(off).toContain('border-transparent')
    expect(off).toContain('text-ink-slate')
  })

  it('Chip has neutral info, selected and not-measured tones (no petrol or verdict colour for them)', () => {
    const info = classOf(html(<Chip tone="info">Info</Chip>), 'data-tone="info"')
    expect(info).toContain('bg-sev-info-wash')
    expect(info).toContain('text-sev-info')
    const selected = classOf(html(<Chip tone="selected">Added</Chip>), 'data-tone="selected"')
    expect(selected).toContain('bg-[var(--chip-selected-bg)]')
    expect(selected).toContain('border-[var(--chip-selected-edge)]')
    const nm = classOf(html(<Chip tone="not-measured">Not measured</Chip>), 'data-tone="not-measured"')
    expect(nm).toContain('bg-not-measured-wash')
    expect(nm).toContain('text-not-measured')
    expect(nm).toContain('border-dashed')
    expect(nm).toContain('border-not-measured-stroke')
    for (const c of [info, nm]) expect(c).not.toMatch(/allow|block|safe|petrol/)
  })
})

describe('RT3: "not measured" uses the not-measured family (3:1 dashed stroke), never ink-faint', () => {
  it('KpiTile not-measured', () => {
    const markup = html(
      <MemoryRouter>
        <KpiTile label="Internet / upstream" state="not-measured" reason="Check not set up" />
      </MemoryRouter>,
    )
    const cls = classOf(markup, 'data-state="not-measured"')
    expect(cls).toContain('border-dashed')
    expect(cls).toContain('border-not-measured-stroke')
    expect(cls).toContain('bg-not-measured-wash')
    expect(cls).not.toContain('border-ink-faint')
  })

  it('HealthStripItem not set up', () => {
    const markup = html(
      <MemoryRouter>
        <HealthStripItem status="not-set-up" label="Internet / upstream" plane="data" detail="Check not set up" />
      </MemoryRouter>,
    )
    const cls = classOf(markup, 'data-status="not-set-up"')
    expect(cls).toContain('border-not-measured-stroke')
    expect(cls).not.toContain('border-ink-faint')
  })

  it('Catalog card of a widget that needs a licence (dashed, no Add)', () => {
    const markup = html(
      <CatalogCard
        entry={{ id: 'dlp.flags', licence_needed: true, sizes: ['M'], source: 'database' }}
        added={false}
        full={false}
        onAdd={() => {}}
      />,
    )
    expect(markup).toContain('border-not-measured-stroke')
    expect(markup).not.toContain('border-ink-faint')
  })
})

describe('green only for status dots and the allow verdict', () => {
  it('Bell "All clear" uses a neutral icon (B04), not the allow green', async () => {
    const m = await mountForTest(
      <BellPanel
        id="bell-panel"
        open
        onClose={() => {}}
        summary={{
          available: true,
          as_of: '2026-12-21T14:01:00Z',
          stale: false,
          scope: 'all',
          counts: { open: { critical: 0, warning: 0, info: 0 }, badge: 0, acked: 0 },
          mine: { unread: 0, snoozed: 0 },
          top: [],
          unchecked_checks: [],
        }}
        items={[]}
        isError={false}
        isLoading={false}
        canAct
        actions={{}}
      />,
    )
    const dialog = document.body.querySelector('[role="dialog"]')
    expect(dialog.textContent).toContain('All clear')
    expect(dialog.innerHTML).not.toMatch(/text-allow|bg-allow/)
    await m.unmount()
  })

  it('the "Open alerts" widget "All clear" (B04 on the dashboard) is neutral too', () => {
    const src = readFileSync(join(SRC, 'features/dashboard/widgets/WidgetBody.jsx'), 'utf8')
    const allClear = src.match(/<CircleCheckIcon[^>]*>\s*\{t\('console\.val\.alertsAllClear'\)\}/)
    expect(allClear, 'the All clear line of AlertsOpen').toBeTruthy()
    expect(allClear[0]).not.toMatch(/text-allow|bg-allow/)
  })

  it('top bar gateway line: the healthy ServerIcon is neutral (an icon, not a status dot); the rail dot stays green', () => {
    const src = readFileSync(join(SRC, 'app/GatewaySyncStatus.jsx'), 'utf8')
    const icon = src.match(/<ServerIcon[^>]*\/>/)
    expect(icon, 'the healthy ServerIcon of the top bar').toBeTruthy()
    expect(icon[0]).not.toMatch(/text-allow|bg-allow/)
    expect(icon[0]).toMatch(/text-ink-slate/)
    // The rail footer's dot is a status dot: green stays allowed there.
    expect(src).toMatch(/state\.state === 'sync' \? 'bg-allow'/)
  })

  it('walk-through finding: the top-bar gateway line never wraps under the search box (every state)', () => {
    const src = readFileSync(join(SRC, 'app/GatewaySyncStatus.jsx'), 'utf8')
    const bar = src.slice(src.indexOf("if (query.isPending) {"))
    const pending = bar.match(/<span className="([^"]*)"[^>]*>\s*<span className="min-w-0 truncate">\{t\('shell\.gatewayChecking'\)\}/)
    const unknownBlock = bar.slice(bar.indexOf('if (query.isError'), bar.indexOf('const healthy'))
    const unavailable = unknownBlock.match(/<button[\s\S]*?className="([^"]*)"/)
    const button = bar.slice(bar.indexOf('const healthy')).match(/<button[\s\S]*?className=\{`([^`]*)`\}/)
    for (const [name, m] of [['checking', pending], ['unavailable', unavailable], ['button', button]]) {
      expect(m, `the ${name} state of the top bar`).toBeTruthy()
      expect(m[1], `${name}: one line`).toMatch(/\bwhitespace-nowrap\b/)
      expect(m[1], `${name}: does not shrink into the search box`).toMatch(/\bshrink-0\b/)
    }
  })

  it('walk-through finding: the gateway line has its own column, a width cap with a full-text title, and shows from xl', () => {
    const src = readFileSync(join(SRC, 'app/GatewaySyncStatus.jsx'), 'utf8')
    const bar = src.slice(src.indexOf("if (query.isPending) {"))
    // CTO (RULING W8 S12 FRAMES 2, B): only the transient "checking" state shows nothing below xl (no flicker).
    const checking = bar.match(/<span className="([^"]*)" title=\{t\('shell\.gatewayChecking'\)\}>/)
    expect(checking, 'checking: outer element with a full-text title').toBeTruthy()
    expect(checking[1], 'checking: shown from xl, where the bar has room').toMatch(/\bxl:inline-flex\b/)
    expect(checking[1]).not.toMatch(/\blg:inline-flex\b/)
    expect(checking[1], 'checking: width cap').toMatch(/\bmax-w-\[16rem\]/)
    // "Unavailable" (503 or unreadable) cannot be verified, so it must not look like silence: an icon from lg.
    const unknownBlock = bar.slice(bar.indexOf('if (query.isError'), bar.indexOf('const healthy'))
    expect(unknownBlock, 'the unavailable text is one string').toMatch(/const unavailable = t\('shell\.gatewayUnavailable'\)/)
    const unknownWrap = unknownBlock.match(/<span className="(relative [^"]*)">\s*<button/)
    expect(unknownWrap, 'unavailable: the button wrapper').toBeTruthy()
    expect(unknownWrap[1], 'unavailable: shown from lg').toMatch(/\blg:inline-flex\b/)
    expect(unknownWrap[1]).not.toMatch(/\bxl:inline-flex\b/)
    expect(unknownWrap[1], 'unavailable: width cap').toMatch(/\bmax-w-\[16rem\]/)
    expect(unknownBlock, 'unavailable: full text as title').toMatch(/<button[\s\S]*?title=\{unavailable\}/)
    expect(unknownBlock, 'unavailable: and as accessible name when only the icon shows').toMatch(/<button[\s\S]*?aria-label=\{unavailable\}/)
    expect(unknownBlock, 'unavailable: words hidden below xl').toMatch(/<span className="hidden min-w-0 truncate xl:inline">\{unavailable\}<\/span>/)
    const unknownIcon = unknownBlock.match(/<CircleQuestionMarkIcon[^>]*\/>/)
    expect(unknownIcon, 'unavailable: an "unknown" icon, not a warning and not healthy').toBeTruthy()
    expect(unknownIcon[0]).not.toMatch(/text-safe|text-allow|text-block/)
    expect(unknownBlock, 'unavailable: the icon opens a panel that leads to Health').toMatch(/role="dialog"[\s\S]*?to="\/health"/)
    // CTO (PUSH W8 TOPBAR follow-up): healthy shows from xl only; a non-healthy gateway keeps a sign from lg as an icon.
    const wrap = bar.match(/<span className=\{`(relative [^`]*)`\}>\s*<button/)
    expect(wrap, 'the button wrapper').toBeTruthy()
    expect(wrap[1], 'width cap').toMatch(/\bmax-w-\[16rem\]/)
    expect(wrap[1], 'from lg when not healthy, from xl when healthy').toMatch(/\$\{showFromLg \? 'lg:inline-flex' : 'xl:inline-flex'\}/)
    expect(src, 'showFromLg is exactly the non-healthy states').toMatch(/const showFromLg = !healthy \|\| state\.entryPointDown/)
    expect(bar, 'the button carries the full text as its title').toMatch(/<button[\s\S]*?title=\{barText\}/)
    expect(bar, 'and as its accessible name, also when only the icon shows').toMatch(/<button[\s\S]*?aria-label=\{barText\}/)
    expect(bar, 'the label is hidden below xl and truncates instead of spilling').toMatch(/<span className="hidden min-w-0 truncate xl:inline">\{barText\}<\/span>/)

    const layout = readFileSync(join(SRC, 'app/AppLayout.jsx'), 'utf8')
    const header = layout.match(/<header className="([^"]*)"/)
    expect(header, 'the top bar').toBeTruthy()
    const lg = header[1].match(/\blg:grid-cols-\[([^\]]*)\]/)
    expect(lg, 'a lg+ grid for the top bar').toBeTruthy()
    const tracks = lg[1].split('_')
    expect(tracks, 'breadcrumb, search, right cluster').toHaveLength(3)
    expect(tracks[2], 'the right cluster sizes to its content, so it never sits under the search box').toBe('auto')
    expect(tracks[0], 'the breadcrumb keeps a minimum').toMatch(/^minmax\((?!0,)[0-9.]+rem,1fr\)$/)
    expect(layout, 'a long user name truncates instead of widening the bar').toMatch(/<span className="hidden min-w-0 max-w-\[10rem\] leading-tight md:block">/)
  })

  it('no icon in the console shell (app/*.jsx) is drawn in the allow green', () => {
    const dir = join(SRC, 'app')
    const green = readdirSync(dir)
      .filter((n) => n.endsWith('.jsx') && !n.includes('.test.'))
      .flatMap((n) => {
        const text = readFileSync(join(dir, n), 'utf8')
        return [...text.matchAll(/<[A-Z][A-Za-z]*Icon\b[^>]*>/g)].filter((m) => /text-allow\b/.test(m[0])).map((m) => `${n}: ${m[0]}`)
      })
    expect(green).toEqual([])
  })
})

describe('D3 / RT4: "Added" in the catalog and the chosen S/M/L size are the selected style', () => {
  it('CatalogCard added uses the chip-selected tokens and edge, not green', () => {
    const markup = html(
      <CatalogCard entry={{ id: 'gauge.fleet', sizes: ['S', 'M'], source: 'database' }} added full={false} onAdd={() => {}} />,
    )
    expect(markup).toContain('bg-[var(--chip-selected-bg)]')
    expect(markup).toContain('text-[var(--chip-selected-fg)]')
    expect(markup).toContain('border-[var(--chip-selected-edge)]')
    expect(markup).not.toMatch(/text-allow|bg-allow/)
  })

  it('WidgetShell size segments: the checked size uses the chip-selected tokens', () => {
    const src = readFileSync(join(SRC, 'features/dashboard/WidgetShell.jsx'), 'utf8')
    const line = src.match(/size === s \? '([^']*)'/)
    expect(line, 'checked size class').toBeTruthy()
    expect(line[1]).toContain('bg-[var(--chip-selected-bg)]')
    expect(line[1]).toContain('text-[var(--chip-selected-fg)]')
    expect(line[1]).toContain('border-[var(--chip-selected-edge)]')
  })
})

describe('RT8: the "/" search key is Readex Pro (font-sans), never the mono font', () => {
  it('ShellSearch kbd', () => {
    const qc = new QueryClient()
    const markup = html(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <ShellSearch />
        </MemoryRouter>
      </QueryClientProvider>,
    )
    const kbd = markup.match(/<kbd[^>]*class="([^"]*)"[^>]*>\s*\/\s*<\/kbd>/)
    expect(kbd, 'the "/" key hint').toBeTruthy()
    expect(kbd[1]).toContain('font-sans')
    expect(kbd[1]).not.toContain('font-mono')
  })
})
