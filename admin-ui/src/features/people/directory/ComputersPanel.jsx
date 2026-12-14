import { useQuery } from '@tanstack/react-query'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { getDirectoryComputers, getDirectorySyncStatus } from '@/shared/lib/adminApi.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { Field } from '@/components/ksar/Field.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { State } from '@/components/ksar/State.jsx'
import { Table, TableCell, TableFrame, TableHead, TableRow } from '@/components/ksar/Table.jsx'
import { Chip } from '@/components/ksar/Chip.jsx'

const DEBOUNCE_MS = 400

function seatChip(row, t) {
  if (row.license_valid) return { label: t('identity.computers.seatLicensed', { defaultValue: 'Licensed seat' }), tone: 'allow' }
  if (row.agent_enrolled) return { label: t('identity.computers.seatEnrolled', { defaultValue: 'Agent enrolled' }), tone: 'safe' }
  return { label: t('identity.computers.seatNone', { defaultValue: 'No agent' }), tone: 'neutral' }
}

export default function ComputersPanel() {
  const { t } = useTranslation('people')
  const [searchInput, setSearchInput] = useState('')
  const [debouncedSearch, setDebouncedSearch] = useState('')

  useEffect(() => {
    const timer = window.setTimeout(() => setDebouncedSearch(searchInput.trim()), DEBOUNCE_MS)
    return () => window.clearTimeout(timer)
  }, [searchInput])

  const searchTooShort = debouncedSearch.length > 0 && debouncedSearch.length < 2
  const effectiveSearch = searchTooShort ? '' : debouncedSearch

  const computersQ = useQuery({
    queryKey: ['admin', 'directory', 'computers', effectiveSearch],
    queryFn: () => getDirectoryComputers({ search: effectiveSearch }),
    enabled: !searchTooShort,
  })

  const syncStatusQ = useQuery({
    queryKey: ['admin', 'directory', 'sync-status'],
    queryFn: () => getDirectorySyncStatus(),
    staleTime: 30_000,
  })

  const items = computersQ.data?.items ?? []
  const summary = computersQ.data?.summary ?? { total: 0, agent_enrolled: 0, licensed_seats: 0 }

  return (
    <div className="flex flex-col gap-4">
      <Notice tone="info" title={t('identity.computers.licenseNoteTitle', { defaultValue: 'How licensing works' })}>
        {t('identity.computers.licenseNote', {
          defaultValue:
            'The appliance holds the enterprise licence and assigns seats at agent enrollment. Agents read licence state from the data plane — they do not store the licence locally.',
        })}
      </Notice>

      <section className="rounded-lg border border-seam bg-panel p-4">
        <p className="text-[0.8125rem] text-ink-slate">
          {t('identity.computers.summary', {
            total: summary.total,
            enrolled: summary.agent_enrolled,
            licensed: summary.licensed_seats,
          })}
        </p>
        <Field
          id="dir-pc-search"
          className="mt-3"
          label={t('identity.computers.searchLabel', { defaultValue: 'Search computers' })}
          value={searchInput}
          onChange={(e) => setSearchInput(e.target.value)}
          placeholder={t('identity.computers.searchPlaceholder', { defaultValue: 'Computer name or DNS host…' })}
          hint={searchTooShort ? t('identity.computers.searchMin', { defaultValue: 'Enter at least two characters to search.' }) : undefined}
        />
      </section>

      {computersQ.isPending ? <State kind="skeleton" title={t('identity.computers.loading', { defaultValue: 'Loading computers…' })} /> : null}

      {computersQ.isError ? (
        <State kind="error" title={t('identity.computers.loadError', { defaultValue: 'Could not load computers' })} onAction={() => computersQ.refetch()}>
          {formatApiError(computersQ.error)}
        </State>
      ) : null}

      {!computersQ.isPending && !computersQ.isError ? (
        <TableFrame label={t('identity.tabComputers')}>
          <TableHead>
            <TableRow>
              <TableCell header>{t('identity.computers.colName', { defaultValue: 'Computer' })}</TableCell>
              <TableCell header>{t('identity.computers.colDns', { defaultValue: 'DNS' })}</TableCell>
              <TableCell header>{t('identity.computers.colOs', { defaultValue: 'OS' })}</TableCell>
              <TableCell header>{t('identity.computers.colAgent', { defaultValue: 'Agent' })}</TableCell>
              <TableCell header>{t('identity.computers.colSeat', { defaultValue: 'Seat / licence' })}</TableCell>
            </TableRow>
          </TableHead>
          <tbody>
            {items.length === 0 ? (
              <TableRow>
                <TableCell colSpan={5}>{t('identity.computers.empty', { defaultValue: 'No computers found. Configure the directory and import computer OUs.' })}</TableCell>
              </TableRow>
            ) : (
              items.map((row) => {
                const seat = seatChip(row, t)
                return (
                  <TableRow key={`${row.name}-${row.dns_hostname}`}>
                    <TableCell>{row.name || '—'}</TableCell>
                    <TableCell host>{row.dns_hostname || '—'}</TableCell>
                    <TableCell>{row.operating_system || '—'}</TableCell>
                    <TableCell>{row.agent_enrolled ? t('identity.computers.agentYes', { defaultValue: 'Enrolled' }) : '—'}</TableCell>
                    <TableCell>
                      <Chip tone={seat.tone}>{seat.label}</Chip>
                    </TableCell>
                  </TableRow>
                )
              })
            )}
          </tbody>
        </TableFrame>
      ) : null}

      {syncStatusQ.data?.last_sync ? (
        <p className="text-xs text-ink-faint">{t('identity.computers.lastSync', { at: syncStatusQ.data.last_sync })}</p>
      ) : null}
    </div>
  )
}
