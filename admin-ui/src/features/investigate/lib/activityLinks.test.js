/**
 * C-03 (broken-hunt 2026-12-21): links into Activity used `?search=`, but Activity reads only `?q=`,
 * so they opened everyone's traffic. One parameter, built in one place.
 */
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { ACTIVITY_SEARCH_PARAM, activityHref } from './activityLinks.js'

const src = (rel) => readFileSync(join(dirname(fileURLToPath(import.meta.url)), rel), 'utf8')

describe('activityHref', () => {
  it('builds /activity?q=… (encoded) with an optional verdict', () => {
    expect(ACTIVITY_SEARCH_PARAM).toBe('q')
    const href = activityHref({ q: 'nadia & co #1', verdict: 'block' })
    const url = new URL(href, 'https://console.test')
    expect(url.pathname).toBe('/activity')
    expect(url.searchParams.get('q')).toBe('nadia & co #1')
    expect(url.searchParams.get('verdict')).toBe('block')
    expect(url.searchParams.has('search')).toBe(false)
  })

  it('leaves out empty values', () => {
    expect(activityHref({ q: '' })).toBe('/activity')
    expect(activityHref({ q: 'x.example' })).toBe('/activity?q=x.example')
  })

  it('is the parameter ActivityPage reads', () => {
    const page = src('../activity/ActivityPage.jsx')
    expect(page).toMatch(/searchParams\.get\(ACTIVITY_SEARCH_PARAM\)/)
    expect(page).not.toMatch(/searchParams\.get\('q'\)/)
  })

  it('Overview "Top blocked" links use it, never ?search=', () => {
    const side = src('../../overview/components/SidePanels.jsx')
    expect(side).not.toMatch(/activity\?search=/)
    expect(side).toMatch(/activityHref\(/)
  })
})
