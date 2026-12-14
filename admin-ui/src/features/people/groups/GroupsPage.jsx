import { useMutation } from '@tanstack/react-query'
import { useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { LockIcon, PencilIcon, PlusIcon } from 'lucide-react'
import {
  createLocalGroup,
  deleteLocalGroup,
  useAccessGroups,
  useInvalidateAccess,
} from '@/features/access/accessApi.js'
import { PAGE_SIZE } from '@/features/access/accessHelpers.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { Button } from '@/components/ksar/Button.jsx'
import { Chip } from '@/components/ksar/Chip.jsx'
import { Dialog } from '@/components/ksar/Dialog.jsx'
import { Field } from '@/components/ksar/Field.jsx'
import { FilterChip } from '@/components/ksar/FilterChip.jsx'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import { State } from '@/components/ksar/State.jsx'
import { Table, TableCell, TableFrame, TableHead, TableRow, TableToolbar } from '@/components/ksar/Table.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { buildGroupRows, filterGroupRows } from '../lib/groupRows.js'

function parseMembers(text) {
  return text
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean)
}

export default function GroupsPage() {
  const { t } = useTranslation('people')
  const toast = useToast()
  const invalidate = useInvalidateAccess()
  const [createOpen, setCreateOpen] = useState(false)
  const [editTarget, setEditTarget] = useState(null)
  const [deleteTarget, setDeleteTarget] = useState(null)
  const [name, setName] = useState('')
  const [description, setDescription] = useState('')
  const [members, setMembers] = useState('')
  const [search, setSearch] = useState('')
  const [sourceFilter, setSourceFilter] = useState('all')
  const [limit, setLimit] = useState(PAGE_SIZE)

  const q = useAccessGroups()

  const upsertMut = useMutation({
    mutationFn: createLocalGroup,
    onSuccess: async () => {
      await invalidate()
      toast(t('access.groups.saveLocal'))
      setCreateOpen(false)
      setEditTarget(null)
      setName('')
      setDescription('')
      setMembers('')
    },
  })

  const deleteMut = useMutation({
    mutationFn: deleteLocalGroup,
    onSuccess: async () => {
      await invalidate()
      toast(t('access.groups.deleteOk'))
      setDeleteTarget(null)
    },
  })

  const rows = useMemo(() => filterGroupRows(buildGroupRows(q.data), { search, sourceFilter }), [q.data, search, sourceFilter])

  const visible = rows.slice(0, limit)
  const hiddenCount = Math.max(0, rows.length - visible.length)
  const baseRows = buildGroupRows(q.data)
  const counts = {
    all: baseRows.length,
    ad: baseRows.filter((r) => r.source === 'ad').length,
    local: baseRows.filter((r) => r.source === 'local').length,
    keycloak: baseRows.filter((r) => r.source === 'keycloak').length,
  }

  function openCreate() {
    setName('')
    setDescription('')
    setMembers('')
    setEditTarget(null)
    setCreateOpen(true)
  }

  function openEdit(g) {
    setEditTarget(g)
    setName(g.name || '')
    setDescription(g.description || '')
    setMembers((g.members_users || []).join(', '))
    setCreateOpen(true)
  }

  function submitUpsert() {
    const trimmed = name.trim()
    if (!trimmed) return
    const body = {
      name: trimmed,
      description: description.trim(),
      members_users: parseMembers(members),
      member_group_refs: editTarget?.member_group_refs || [],
    }
    if (editTarget?.groupId) body.group_id = editTarget.groupId
    upsertMut.mutate(body)
  }

  function sourceLabel(source) {
    if (source === 'ad') return t('access.groups.sourceAd')
    if (source === 'local') return t('access.groups.sourceLocal')
    return t('access.groups.sourceKeycloak')
  }

  return (
    <StandardPage
      title={t('access.groups.title')}
      subtitle={t('access.groups.subtitle')}
      honesty={t('access.groups.defaultHonesty')}
      actions={
        <Button type="button" onClick={openCreate}>
          <PlusIcon className="size-3.5" aria-hidden />
          {t('access.groups.createLocal')}
        </Button>
      }
    >
      <p className="text-[0.8125rem] text-ink-slate">
        {t('access.groups.directoryHint')}{' '}
        <Link className="text-petrol underline-offset-2 hover:underline" to="/directory?tab=import">
          {t('access.groups.importLink')}
        </Link>
      </p>

      {q.isError ? (
        <State kind="error" title={t('access.groups.loadError')} onAction={() => q.refetch()}>
          {formatApiError(q.error)}
        </State>
      ) : null}

      {q.isPending ? <State kind="skeleton" title={t('access.groups.cardTitle')} /> : null}

      {q.isSuccess && counts.all === 0 ? (
        <State
          kind="empty"
          title={t('access.groups.allEmpty')}
          actionLabel={t('access.groups.createLocal')}
          onAction={openCreate}
        >
          {t('access.groups.allEmptyHint')}
        </State>
      ) : null}

      {q.isSuccess && counts.all > 0 ? (
        <Table>
          <TableToolbar>
            <Field
              id="group-search"
              value={search}
              onChange={(e) => {
                setSearch(e.target.value)
                setLimit(PAGE_SIZE)
              }}
              placeholder={t('access.groups.search')}
              aria-label={t('access.groups.search')}
            />
            {['all', 'local', 'ad', 'keycloak'].map((key) => (
              <FilterChip key={key} selected={sourceFilter === key} onClick={() => { setSourceFilter(key); setLimit(PAGE_SIZE) }}>
                {t(`access.groups.filter.${key}`)} <span className="tabular-nums text-ink-faint">{counts[key]}</span>
              </FilterChip>
            ))}
          </TableToolbar>

          {visible.length === 0 ? (
            <State kind="empty" title={t('access.groups.noMatch')} />
          ) : (
            <TableFrame label={t('access.groups.cardTitle')}>
              <TableHead>
                <TableRow>
                  <TableCell header>{t('access.groups.colName')}</TableCell>
                  <TableCell header>{t('access.groups.colSource')}</TableCell>
                  <TableCell header className="hidden md:table-cell">
                    {t('access.groups.colMembers')}
                  </TableCell>
                  <TableCell header>{t('access.groups.colActions')}</TableCell>
                </TableRow>
              </TableHead>
              <tbody>
                {visible.map((g) => (
                  <TableRow key={g.key}>
                    <TableCell>
                      <span className="font-medium">{g.name}</span>
                      {g.truncated ? <Chip tone="neutral" className="ms-2">{t('access.groups.truncated')}</Chip> : null}
                      {g.meta ? <div className="mt-0.5 font-mono text-xs text-ink-faint">{g.meta}</div> : null}
                      {g.author == null && g.source === 'local' ? (
                        <div className="text-xs text-ink-faint">{t('access.groups.authorGap', { defaultValue: 'Local group author not returned by API yet.' })}</div>
                      ) : g.author ? (
                        <div className="text-xs text-ink-faint">{t('access.groups.createdBy', { author: g.author })}</div>
                      ) : null}
                    </TableCell>
                    <TableCell>
                      <Chip tone="neutral">{sourceLabel(g.source)}</Chip>
                    </TableCell>
                    <TableCell className="hidden tabular-nums md:table-cell">
                      {g.members == null ? '—' : g.members}
                      {g.nested ? ` · ${t('access.groups.nested', { count: g.nested })}` : ''}
                    </TableCell>
                    <TableCell>
                      {g.editable ? (
                        <div className="flex flex-wrap gap-1">
                          <Button type="button" variant="ghost" size="sm" onClick={() => openEdit(g)}>
                            <PencilIcon className="size-3.5" aria-hidden />
                            {t('access.groups.rename')}
                          </Button>
                          <Button type="button" variant="ghost" size="sm" disabled={deleteMut.isPending} onClick={() => setDeleteTarget(g)}>
                            {t('common.delete')}
                          </Button>
                        </div>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-xs text-ink-faint" title={t('access.groups.readOnly')}>
                          <LockIcon className="size-3.5" aria-hidden />
                          {t('access.groups.readOnlyShort')}
                        </span>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </tbody>
            </TableFrame>
          )}

          {hiddenCount > 0 ? (
            <Button type="button" variant="secondary" size="sm" onClick={() => setLimit((n) => n + PAGE_SIZE)}>
              {t('access.common.showMore', { count: Math.min(PAGE_SIZE, hiddenCount) })}
            </Button>
          ) : null}
        </Table>
      ) : null}

      <Dialog
        open={createOpen}
        title={editTarget ? t('access.groups.editTitle') : t('access.groups.createTitle')}
        description={t('access.groups.createDetail')}
        onClose={() => {
          if (!upsertMut.isPending) {
            setCreateOpen(false)
            upsertMut.reset()
            setEditTarget(null)
          }
        }}
        onConfirm={submitUpsert}
        confirmLabel={editTarget ? t('access.groups.saveLocal') : t('access.groups.createLocal')}
        confirmDisabled={upsertMut.isPending || !name.trim()}
        inline
      >
        {upsertMut.isError ? <p className="text-sm text-block">{formatApiError(upsertMut.error)}</p> : null}
        <Field id="access-local-name" label={t('access.groups.colName')} value={name} onChange={(e) => setName(e.target.value)} required maxLength={128} autoFocus />
        <Field id="access-local-desc" label={t('access.groups.colDescription')} value={description} onChange={(e) => setDescription(e.target.value)} maxLength={512} />
        <Field
          id="access-local-members"
          label={t('access.groups.membersHint')}
          value={members}
          onChange={(e) => setMembers(e.target.value)}
          placeholder="user1@corp.example, user2@corp.example"
        />
      </Dialog>

      <Dialog
        open={Boolean(deleteTarget)}
        title={t('access.groups.deleteTitle', { name: deleteTarget?.name || '' })}
        description={t('access.groups.deleteBody')}
        danger
        onClose={() => !deleteMut.isPending && setDeleteTarget(null)}
        onConfirm={() => deleteTarget && deleteMut.mutate(deleteTarget.groupId)}
        confirmLabel={deleteMut.isPending ? t('access.groups.deleting') : t('access.groups.deleteConfirmBtn')}
        confirmDisabled={deleteMut.isPending}
      >
        {deleteMut.isError ? <p className="text-sm text-block">{formatApiError(deleteMut.error)}</p> : null}
      </Dialog>
    </StandardPage>
  )
}
