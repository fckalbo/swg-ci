import { useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { ChevronRightIcon } from 'lucide-react'
import { useAuth } from '@/app/AuthContext.jsx'
import { FilterChip } from '@/components/ksar/FilterChip.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { PageHead } from '@/components/ksar/PageHead.jsx'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import { State } from '@/components/ksar/State.jsx'
import { Table, TableCell, TableFrame, TableHead, TableRow, TableSkeleton } from '@/components/ksar/Table.jsx'
import { LongTask } from '@/shared/ui/LongTask.jsx'
import { listTasks } from './api.js'
import { defaultFiltersForRole } from './roleDefaults.js'

function primaryRole(auth) {
  if (auth.isSuperadmin) return 'superadmin'
  if (auth.isAdmin) return 'admin'
  if (auth.canPolicyEdit) return 'policy_editor'
  if (auth.canAuditRead) return 'auditor'
  return 'admin'
}

function defaultStateParam(defaults) {
  if (!defaults.states || defaults.states.length === 0) return 'all'
  if (defaults.states.length === 1) return defaults.states[0]
  return defaults.states.join(',')
}

function resolveTaskLabel(task, t) {
  const title = task?.title
  if (title && typeof title === 'object' && title.key) {
    return t(title.key, { ...(title.params || {}), defaultValue: title.key })
  }
  if (typeof title === 'string' && title) return title
  return task?.kind || task?.id || ''
}

export default function TasksPage() {
  const { t } = useTranslation()
  const auth = useAuth()
  const role = primaryRole(auth)
  const defaults = defaultFiltersForRole(role)
  const [stateFilter, setStateFilter] = useState(() => defaultStateParam(defaults))
  const [period, setPeriod] = useState(defaults.period)
  const [mine, setMine] = useState(defaults.mine)
  const readOnly = role === 'auditor' || (!auth.isAdmin && !auth.canPolicyEdit)

  const query = useQuery({
    queryKey: ['tasks', 'list', stateFilter, period, mine],
    queryFn: () =>
      listTasks({
        state: stateFilter === 'all' ? undefined : stateFilter,
        since: period,
        mine: mine || undefined,
      }),
    refetchInterval: 15_000,
  })

  // Unfiltered (by state) list for chip counts — same period/mine, never drop rows by role client-side.
  const countsQuery = useQuery({
    queryKey: ['tasks', 'counts', period, mine],
    queryFn: () =>
      listTasks({
        since: period,
        mine: mine || undefined,
      }),
    refetchInterval: 15_000,
  })

  const items = useMemo(() => query.data?.items || [], [query.data])
  const countItems = useMemo(() => countsQuery.data?.items || [], [countsQuery.data])

  const chipCount = (id) => {
    if (id === 'all') return countItems.length
    return countItems.filter((x) => x.state === id).length
  }

  const filters = [
    { id: 'all', label: t('tasks.filter.all') },
    { id: 'running', label: t('tasks.filter.running') },
    { id: 'waiting', label: t('tasks.filter.waiting') },
    { id: 'failed', label: t('tasks.filter.failed') },
    { id: 'done', label: t('tasks.filter.done') },
    { id: 'cancelled', label: t('tasks.filter.cancelled') },
  ]

  const selectedChip = (id) => {
    if (stateFilter === 'all') return id === 'all'
    if (id === 'all') return false
    return String(stateFilter)
      .split(',')
      .map((s) => s.trim())
      .includes(id)
  }

  return (
    <StandardPage>
      <PageHead title={t('tasks.title')} subtitle={t('tasks.subtitle')} />
      {readOnly ? <Notice tone="info">{t('tasks.viewOnly')}</Notice> : null}
      <div className="mb-4 flex flex-wrap gap-2">
        {filters.map((f) => (
          <FilterChip
            key={f.id}
            data-chip-id={f.id}
            data-count={chipCount(f.id)}
            selected={selectedChip(f.id)}
            onClick={() => setStateFilter(f.id)}
            count={chipCount(f.id)}
          >
            {f.label}
          </FilterChip>
        ))}
      </div>
      <div className="mb-4 flex flex-wrap gap-3 text-sm">
        <label className="flex items-center gap-2">
          <span className="text-ink-slate">{t('tasks.startedBy')}</span>
          <select
            className="rounded-md border border-seam bg-panel px-2 py-1"
            value={mine ? 'me' : 'anyone'}
            onChange={(e) => setMine(e.target.value === 'me')}
          >
            <option value="me">{t('tasks.startedByMe')}</option>
            <option value="anyone">{t('tasks.startedByAnyone')}</option>
          </select>
        </label>
        <label className="flex items-center gap-2">
          <span className="text-ink-slate">{t('tasks.period')}</span>
          <select
            className="rounded-md border border-seam bg-panel px-2 py-1"
            value={period}
            onChange={(e) => setPeriod(e.target.value)}
          >
            <option value="24h">{t('tasks.period24h')}</option>
            <option value="7d">{t('tasks.period7d')}</option>
            <option value="30d">{t('tasks.period30d')}</option>
          </select>
        </label>
      </div>
      {query.isLoading ? (
        <TableSkeleton rows={4} />
      ) : query.isError ? (
        <State
          kind="error"
          title={t('tasks.errorTitle')}
          actionLabel={t('common.longTask.tryAgain')}
          onAction={() => query.refetch()}
        >
          {t('tasks.errorBody')}
        </State>
      ) : items.length === 0 ? (
        <State kind="empty" title={t('tasks.empty')}>
          {t('tasks.emptyBody')}
        </State>
      ) : (
        <TableFrame>
          <Table>
            <TableHead>
              <TableRow>
                <TableCell header>{t('tasks.col.state')}</TableCell>
                <TableCell header>{t('tasks.col.task')}</TableCell>
                <TableCell header>{t('tasks.col.startedBy')}</TableCell>
                <TableCell header>{t('tasks.col.progress')}</TableCell>
                <TableCell header>{null}</TableCell>
              </TableRow>
            </TableHead>
            <tbody>
              {items.map((task) => (
                <TableRow key={task.id}>
                  <TableCell>
                    <LongTask task={task} size="row" />
                  </TableCell>
                  <TableCell>
                    <Link to={`/tasks/${task.id}`} className="font-medium text-ink hover:underline">
                      {resolveTaskLabel(task, t)}
                    </Link>
                  </TableCell>
                  <TableCell>{task.started_by}</TableCell>
                  <TableCell>
                    {Array.isArray(task.steps) && task.steps.length >= 2
                      ? t('common.longTask.step', {
                          n: Math.max(1, task.steps.findIndex((s) => s.state === 'current') + 1),
                          m: task.steps.length,
                          name: '',
                        })
                      : null}
                  </TableCell>
                  <TableCell>
                    <Link to={`/tasks/${task.id}`} aria-label={t('tasks.openDetail')}>
                      <ChevronRightIcon className="size-4 rtl:rotate-180" />
                    </Link>
                  </TableCell>
                </TableRow>
              ))}
            </tbody>
          </Table>
        </TableFrame>
      )}
    </StandardPage>
  )
}
