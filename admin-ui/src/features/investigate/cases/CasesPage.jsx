import { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Link, useSearchParams } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { ChevronRightIcon } from 'lucide-react'
import { Button } from '@/components/ksar/Button.jsx'
import { FilterField } from '@/components/ksar/FilterField.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { PageHead } from '@/components/ksar/PageHead.jsx'
import { State } from '@/components/ksar/State.jsx'
import { Tabs } from '@/components/ksar/Tabs.jsx'
import { api } from '@/shared/lib/api.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import {
  CASE_TAB_CLOSED,
  CASE_TAB_FALSE,
  CASE_TAB_NEEDS,
  caseTabCounts,
  filterCasesByTab,
} from '../lib/caseTabs.js'
import { caseSummaryLine } from '../lib/caseSummary.js'

async function listCases(person) {
  const params = { limit: 100 }
  if (person) params.person = person
  const { data } = await api.get('/api/v1/cases', { params })
  return data
}

function storyParts(c) {
  return {
    person: Boolean(c.person || c.person_principal),
    pc: Boolean(c.device_id || c.hostname),
    sites: (c.hosts || []).length > 0,
    files: (c.files || []).length > 0,
    email: (c.email_refs || []).length > 0,
  }
}

export default function CasesPage() {
  const { t } = useTranslation('investigate')
  const [searchParams, setSearchParams] = useSearchParams()
  const personQ = searchParams.get('person') || ''
  const tab = searchParams.get('tab') || CASE_TAB_NEEDS
  const [personDraft, setPersonDraft] = useState(personQ)

  const q = useQuery({
    queryKey: ['investigate', 'cases', personQ],
    queryFn: () => listCases(personQ || undefined),
    refetchInterval: 20_000,
  })

  const items = useMemo(() => (Array.isArray(q.data?.items) ? q.data.items : []), [q.data?.items])
  const counts = useMemo(() => caseTabCounts(items), [items])
  const visible = useMemo(() => filterCasesByTab(items, tab), [items, tab])
  const correlatorOff = q.isSuccess && q.data && q.data.ff_correlator_enabled === false

  const tabs = [
    { id: CASE_TAB_NEEDS, label: t('cases.tab.needs', { count: counts[CASE_TAB_NEEDS] }) },
    { id: CASE_TAB_CLOSED, label: t('cases.tab.closed', { count: counts[CASE_TAB_CLOSED] }) },
    { id: CASE_TAB_FALSE, label: t('cases.tab.false', { count: counts[CASE_TAB_FALSE] }) },
  ]

  return (
    <div className="flex flex-col gap-5" data-testid="investigate-cases">
      <PageHead title={t('cases.title')} subtitle={t('cases.subtitle')} />

      {q.isError ? (
        <State kind="error" title={t('cases.loadError')}>
          {formatApiError(q.error)}
        </State>
      ) : (
        <>
          {correlatorOff ? (
            <div data-testid="cases-correlator-off">
              <Notice tone="warning" title={t('cases.correlatorOff')}>
                {t('cases.correlatorOffDetail')}
              </Notice>
            </div>
          ) : null}

          <Tabs
            label={t('cases.title')}
            tabs={tabs}
            value={tab}
            onChange={(id) => {
              const next = new URLSearchParams(searchParams)
              next.set('tab', id)
              setSearchParams(next)
            }}
          />

          <form
            className="flex flex-wrap items-end gap-3"
            onSubmit={(e) => {
              e.preventDefault()
              const next = new URLSearchParams(searchParams)
              const v = personDraft.trim()
              if (v) next.set('person', v)
              else next.delete('person')
              setSearchParams(next)
            }}
          >
            <FilterField
              id="cases-person"
              label={t('cases.personFilter')}
              value={personDraft}
              onChange={(e) => setPersonDraft(e.target.value)}
              placeholder={t('cases.personPlaceholder')}
            />
            <Button type="submit" variant="secondary">
              {t('cases.filterApply')}
            </Button>
          </form>

          {q.isPending ? (
            <State kind="skeleton" />
          ) : visible.length === 0 ? (
            <State kind="empty" title={t('cases.empty')} />
          ) : (
            <ul className="flex flex-col gap-2">
              {visible.map((c) => {
                const parts = storyParts(c)
                return (
                  <li key={c.case_id}>
                    <Link
                      to={`/cases/${c.case_id}`}
                      className="flex flex-wrap items-center gap-3 rounded-lg border border-seam bg-panel px-4 py-3 hover:bg-panel-sunk"
                    >
                      <div className="min-w-0 flex-1">
                        <p className="font-medium text-ink">
                          {[c.person_principal || c.person, c.hostname || c.device_id].filter(Boolean).join(' · ') ||
                            t('cases.noIdentity')}
                        </p>
                        <p className="mt-1 text-sm text-ink-slate">{caseSummaryLine(c, t)}</p>
                        <p className="mt-2 flex flex-wrap gap-2 text-xs text-ink-slate">
                          <span data-lit={parts.person}>{t('cases.piece.person')}</span>
                          <span data-lit={parts.pc}>{t('cases.piece.pc')}</span>
                          <span data-lit={parts.sites}>{t('cases.piece.sites')}</span>
                          <span data-lit={parts.files}>{t('cases.piece.files')}</span>
                          <span data-lit={parts.email}>{t('cases.piece.email')}</span>
                        </p>
                      </div>
                      <span className="text-xs text-ink-slate">{c.status}</span>
                      <ChevronRightIcon className="size-4 text-ink-slate" aria-hidden />
                    </Link>
                  </li>
                )
              })}
            </ul>
          )}

          <Notice tone="info" title={t('cases.listHonestyTitle')}>
            {t('cases.listHonestyDetail')}
          </Notice>
        </>
      )}
    </div>
  )
}
