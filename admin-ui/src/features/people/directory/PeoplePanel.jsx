import { useQuery } from '@tanstack/react-query'
import { useCallback, useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { getDirectorySyncStatus, getDirectoryUsers } from '@/shared/lib/adminApi.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { Button } from '@/components/ksar/Button.jsx'
import { Field } from '@/components/ksar/Field.jsx'
import { State } from '@/components/ksar/State.jsx'
import { TableCell, TableFrame, TableHead, TableRow } from '@/components/ksar/Table.jsx'
import { formatRelativeTime } from '../lib/formatRelativeTime.js'

const PAGE_SIZE = 50
const DEBOUNCE_MS = 400

export default function PeoplePanel() {
  const { t } = useTranslation('people')
  const [searchInput, setSearchInput] = useState('')
  const [debouncedSearch, setDebouncedSearch] = useState('')
  const [first, setFirst] = useState(0)

  useEffect(() => {
    const timer = window.setTimeout(() => setDebouncedSearch(searchInput.trim()), DEBOUNCE_MS)
    return () => window.clearTimeout(timer)
  }, [searchInput])

  const searchTooShort = debouncedSearch.length > 0 && debouncedSearch.length < 3
  const effectiveSearch = searchTooShort ? '' : debouncedSearch
  const canQueryUsers = !searchTooShort

  const usersQ = useQuery({
    queryKey: ['admin', 'directory', 'users', effectiveSearch, first, PAGE_SIZE],
    queryFn: () => getDirectoryUsers({ search: effectiveSearch, first, max: PAGE_SIZE }),
    enabled: canQueryUsers,
  })

  const syncStatusQ = useQuery({
    queryKey: ['admin', 'directory', 'sync-status'],
    queryFn: () => getDirectorySyncStatus(),
    staleTime: 30_000,
  })

  const lastSyncedText = useMemo(() => {
    const iso = usersQ.data?.last_sync || syncStatusQ.data?.last_sync || null
    return t('identity.people.lastSync', {
      time: iso ? formatRelativeTime(iso) : t('identity.import.never'),
    })
  }, [usersQ.data?.last_sync, syncStatusQ.data?.last_sync, t])

  const clearSearch = useCallback(() => {
    setSearchInput('')
    setDebouncedSearch('')
    setFirst(0)
  }, [])

  const items = usersQ.data?.items ?? []
  const hasMore = Boolean(usersQ.data?.has_more)
  const inProgress = Boolean(syncStatusQ.data?.in_progress)

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-2 text-[0.8125rem] text-ink-slate">
        <p>{lastSyncedText}</p>
        {inProgress ? <span>{t('identity.import.inProgress')}</span> : null}
      </div>

      <Field
        id="dir-people-search"
        label={t('identity.people.searchLabel', { defaultValue: 'Search directory' })}
        value={searchInput}
        onChange={(e) => {
          setSearchInput(e.target.value)
          setFirst(0)
        }}
        placeholder={t('identity.people.searchPlaceholder', { defaultValue: 'Username, email, or name…' })}
        hint={searchTooShort ? t('identity.people.searchMin', { defaultValue: 'Type at least three characters to search.' }) : t('identity.people.upnGap', { defaultValue: 'UPN is shown as email when the API does not return a separate field.' })}
      />
      {searchInput ? (
        <Button type="button" variant="ghost" size="sm" className="self-start" onClick={clearSearch}>
          {t('common.clear', { defaultValue: 'Clear' })}
        </Button>
      ) : null}

      {usersQ.isPending && canQueryUsers ? <State kind="skeleton" title={t('identity.people.loading', { defaultValue: 'Loading people…' })} /> : null}

      {usersQ.isError ? (
        <State kind="error" title={t('identity.people.loadError', { defaultValue: 'Could not load directory people' })} onAction={() => usersQ.refetch()}>
          {formatApiError(usersQ.error)}
        </State>
      ) : null}

      {!usersQ.isPending && !usersQ.isError && canQueryUsers && items.length === 0 ? (
        <State kind="empty" title={t('identity.people.empty', { defaultValue: 'No people match this page' })} />
      ) : null}

      {!usersQ.isPending && !usersQ.isError && items.length > 0 ? (
        <>
          <TableFrame label={t('identity.tabPeople', { defaultValue: t('identity.users') })}>
            <TableHead>
              <TableRow>
                <TableCell header>{t('identity.people.colUsername', { defaultValue: 'Username' })}</TableCell>
                <TableCell header>{t('identity.people.colName', { defaultValue: 'Full name' })}</TableCell>
                <TableCell header>{t('identity.people.colEmail', { defaultValue: 'Email / UPN' })}</TableCell>
                <TableCell header>{t('identity.people.colSource', { defaultValue: 'Source' })}</TableCell>
                <TableCell header>{t('identity.people.colStatus', { defaultValue: 'Status' })}</TableCell>
              </TableRow>
            </TableHead>
            <tbody>
              {items.map((row) => (
                <TableRow key={row.username}>
                  <TableCell host>{row.username}</TableCell>
                  <TableCell>{row.full_name || '—'}</TableCell>
                  <TableCell host>{row.email || '—'}</TableCell>
                  <TableCell>{row.source || '—'}</TableCell>
                  <TableCell>{row.enabled ? t('identity.people.enabled', { defaultValue: 'Enabled' }) : t('identity.people.disabled', { defaultValue: 'Disabled' })}</TableCell>
                </TableRow>
              ))}
            </tbody>
          </TableFrame>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <Button type="button" variant="secondary" size="sm" disabled={first <= 0} onClick={() => setFirst((f) => Math.max(0, f - PAGE_SIZE))}>
              {t('common.previous', { defaultValue: 'Previous' })}
            </Button>
            <span className="text-xs text-ink-faint">
              {t('identity.people.pageMeta', { first, size: PAGE_SIZE, more: hasMore ? '+' : '' })}
            </span>
            <Button type="button" variant="secondary" size="sm" disabled={!hasMore} onClick={() => setFirst((f) => f + PAGE_SIZE)}>
              {t('common.next', { defaultValue: 'Next' })}
            </Button>
          </div>
        </>
      ) : null}
    </div>
  )
}
