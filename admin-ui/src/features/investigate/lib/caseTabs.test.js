import { describe, expect, it } from 'vitest'
import { CASE_TAB_FALSE, CASE_TAB_NEEDS, caseTabCounts, caseTabForStatus, filterCasesByTab } from './caseTabs.js'

describe('caseTabs', () => {
  const items = [
    { status: 'open' },
    { status: 'investigating' },
    { status: 'resolved' },
    { status: 'false_positive' },
  ]

  it('assigns tabs by status', () => {
    expect(caseTabForStatus('open')).toBe(CASE_TAB_NEEDS)
    expect(caseTabForStatus('false_positive')).toBe(CASE_TAB_FALSE)
  })

  it('filters and counts', () => {
    expect(filterCasesByTab(items, CASE_TAB_NEEDS)).toHaveLength(2)
    expect(caseTabCounts(items)[CASE_TAB_FALSE]).toBe(1)
  })
})
