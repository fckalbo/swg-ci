import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  getDirectoryOus,
  getDirectorySyncPolicy,
  getDirectorySyncStatus,
  postDirectorySync,
  putDirectorySyncPolicy,
} from '@/shared/lib/adminApi.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { Button } from '@/components/ksar/Button.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { State } from '@/components/ksar/State.jsx'
import { Toggle } from '@/components/ksar/Toggle.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'

/** @typedef {{ dn: string, name: string, object_class?: string, children?: OuNode[], user_count?: number, computer_count?: number }} OuNode */

/** W8's English for people ``identity.import.errors.unreadableNotice`` (W11 s3 round 6c; W8's drift test reads it). */
export const UNREADABLE_NOTICE_DEFAULT =
  'The saved directory sync settings could not be read from the database, so they are not shown here and cannot be changed. Check the database on Service status, then reload this page.'

/** Round 6c: the sidecar's 503 ``directory_policy_unreadable`` (round 6). W8 switches this to its helper later. */
function isPolicyUnreadable(err) {
  return err?.response?.status === 503 && err?.response?.data?.detail?.code === 'directory_policy_unreadable'
}

/** Round 6c: the one place that builds the text for a failed read of the saved selection. */
function policyErrorText(t, err) {
  if (!isPolicyUnreadable(err)) return formatApiError(err)
  const message = err.response.data.detail.message
  return t('identity.import.errors.policyUnreadable', {
    defaultValue: typeof message === 'string' && message ? message : formatApiError(err),
  })
}

/** @param {OuNode[]} nodes @param {string[]} acc */
function collectDns(nodes, acc = []) {
  for (const node of nodes || []) {
    if (node?.dn) acc.push(node.dn)
    if (node?.children?.length) collectDns(node.children, acc)
  }
  return acc
}

function OuRow({ node, selected, onToggle, depth = 0 }) {
  const counts =
    node.user_count != null || node.computer_count != null
      ? ` · ${node.user_count ?? '—'} / ${node.computer_count ?? '—'}`
      : ''
  const id = `ou-${node.dn}`
  return (
    <div className="space-y-1">
      <label
        htmlFor={id}
        className="flex cursor-pointer items-center gap-2 rounded px-1 py-1 text-sm hover:bg-panel-sunk"
        style={{ paddingInlineStart: `${depth * 16 + 4}px` }}
      >
        <input id={id} type="checkbox" className="size-4 rounded border border-seam-strong" checked={selected.has(node.dn)} onChange={() => onToggle(node.dn)} />
        <span className="font-medium text-ink">{node.name}</span>
        <span className="font-mono text-xs text-ink-faint">{node.dn}{counts}</span>
      </label>
      {(node.children || []).map((child) => (
        <OuRow key={child.dn} node={child} selected={selected} onToggle={onToggle} depth={depth + 1} />
      ))}
    </div>
  )
}

export default function ImportPanel() {
  const { t } = useTranslation('people')
  const toast = useToast()
  const qc = useQueryClient()
  const [selected, setSelected] = useState(() => new Set())
  const [includeUsers, setIncludeUsers] = useState(true)
  const [includeComputers, setIncludeComputers] = useState(true)
  const [includeGroups, setIncludeGroups] = useState(false)
  const [hydratedPolicy, setHydratedPolicy] = useState(false)

  const ousQ = useQuery({ queryKey: ['admin', 'directory', 'ous'], queryFn: () => getDirectoryOus() })
  const policyQ = useQuery({ queryKey: ['admin', 'directory', 'sync-policy'], queryFn: () => getDirectorySyncPolicy() })
  const statusQ = useQuery({
    queryKey: ['admin', 'directory', 'sync-status'],
    queryFn: () => getDirectorySyncStatus(),
    refetchInterval: (query) => (query.state.data?.in_progress ? 4000 : 30_000),
  })

  useEffect(() => {
    if (hydratedPolicy || !policyQ.data) return
    setSelected(new Set(policyQ.data.selected_ou_dns || []))
    setIncludeUsers(policyQ.data.include_users !== false)
    setIncludeComputers(policyQ.data.include_computers !== false)
    setIncludeGroups(policyQ.data.include_groups === true)
    setHydratedPolicy(true)
  }, [hydratedPolicy, policyQ.data])

  const tree = ousQ.data?.items ?? []
  const allDns = useMemo(() => collectDns(tree), [tree])

  function toggleOu(dn) {
    setSelected((prev) => {
      const next = new Set(prev)
      if (next.has(dn)) next.delete(dn)
      else next.add(dn)
      return next
    })
  }

  const policyPayload = () => ({
    selected_ou_dns: [...selected],
    include_users: includeUsers,
    include_computers: includeComputers,
    include_groups: includeGroups,
  })

  const saveMut = useMutation({
    mutationFn: () => putDirectorySyncPolicy(policyPayload()),
    onSuccess: () => {
      toast(t('identity.import.saveOk', { defaultValue: 'Import selection saved.' }))
      void qc.invalidateQueries({ queryKey: ['admin', 'directory', 'sync-policy'] })
      void qc.invalidateQueries({ queryKey: ['admin', 'directory', 'sync-status'] })
    },
  })

  const syncMut = useMutation({
    mutationFn: () => postDirectorySync(policyPayload()),
    onSuccess: (data) => {
      toast(
        t('identity.import.syncOk', {
          users: data?.users_imported ?? 0,
          computers: data?.computers_imported ?? 0,
        }),
      )
      void qc.invalidateQueries({ queryKey: ['admin', 'directory'] })
    },
  })

  const lastSync = statusQ.data?.snapshot_synced_at || statusQ.data?.last_sync || null
  const lastDrift = statusQ.data?.last_drift || null
  const inProgress = Boolean(statusQ.data?.in_progress || syncMut.isPending)
  // Round 6c (CTO, P2): from first render, the selection, its switches, Save and Sync wait for a good read of
  // the saved selection; a read that fails never shows the defaults as saved. An unreadable one stops them too.
  const policyUnreadable = policyQ.isError && isPolicyUnreadable(policyQ.error)
  const policyReady = hydratedPolicy && !policyUnreadable
  const canSync =
    policyReady && selected.size > 0 && (includeUsers || includeComputers || includeGroups) && !inProgress

  if (ousQ.isPending || policyQ.isPending) {
    return <State kind="skeleton" title={t('identity.import.ous')} />
  }

  return (
    <div className="flex flex-col gap-4">
      <Notice tone="info" title={t('identity.import.hint')} />

      <section className="rounded-lg border border-seam bg-panel p-4">
        <h2 className="text-sm font-semibold text-ink">{t('identity.import.ous')}</h2>
        <p className="mt-1 text-[0.8125rem] text-ink-slate">{t('identity.import.selectOus')}</p>
        <p className="mt-1 text-xs text-ink-faint">{t('identity.import.ouCountsGap', { defaultValue: 'Per-OU people and PC counts may be missing from the API — counts show as — when unavailable.' })}</p>

        {policyQ.isError ? (
          <State kind="error" title={t('identity.ldap.loadFailed')}>
            {policyErrorText(t, policyQ.error)}
          </State>
        ) : null}

        {ousQ.isError ? (
          <State kind="error" title={t('identity.import.loadFailed')}>
            {formatApiError(ousQ.error)}
          </State>
        ) : null}

        {!ousQ.isError && allDns.length === 0 ? (
          <State kind="empty" title={t('identity.import.emptyTree')} />
        ) : null}

        {policyReady && !ousQ.isError && tree.length > 0 ? (
          <div className="mt-4 max-h-[28rem] space-y-1 overflow-y-auto rounded-lg border border-seam p-2">
            {tree.map((node) => (
              <OuRow key={node.dn} node={node} selected={selected} onToggle={toggleOu} />
            ))}
          </div>
        ) : null}

        {policyReady ? (
          <>
            <p className="mt-2 text-xs text-ink-faint">{t('identity.import.selectedCount', { count: selected.size })}</p>

            <div className="mt-4 flex flex-col gap-2">
              <Toggle id="inc-users" label={t('identity.import.includeUsers')} checked={includeUsers} onChange={setIncludeUsers} />
              <Toggle id="inc-pcs" label={t('identity.import.includeComputers')} checked={includeComputers} onChange={setIncludeComputers} />
              <Toggle id="inc-groups" label={t('identity.import.includeGroups')} checked={includeGroups} onChange={setIncludeGroups} />
            </div>
          </>
        ) : null}

        <div className="mt-4 flex flex-wrap gap-2">
          <Button type="button" variant="secondary" disabled={!policyReady || saveMut.isPending} onClick={() => policyReady && saveMut.mutate()}>
            {saveMut.isPending ? t('common.saving') : t('identity.import.savePolicy')}
          </Button>
          <Button type="button" disabled={!canSync} onClick={() => canSync && syncMut.mutate()}>
            {inProgress ? t('identity.import.syncing') : t('identity.import.syncNow')}
          </Button>
        </div>
        {policyUnreadable ? (
          <p className="mt-2 text-[0.8125rem] text-ink-slate">
            {t('identity.import.errors.unreadableNotice', { defaultValue: UNREADABLE_NOTICE_DEFAULT })}
          </p>
        ) : null}

        {saveMut.isError ? (
          <Notice tone="warning" title={t('identity.import.saveFailed')} className="mt-4">
            {formatApiError(saveMut.error)}
          </Notice>
        ) : null}
        {syncMut.isError ? (
          <Notice tone="warning" title={t('identity.import.syncFailed')} className="mt-4">
            {formatApiError(syncMut.error)}
          </Notice>
        ) : null}
      </section>

      <section className="rounded-lg border border-seam bg-panel p-4 text-[0.8125rem] text-ink-slate">
        <h2 className="text-sm font-semibold text-ink">{t('identity.import.status')}</h2>
        <p className="mt-2">
          <span className="text-ink-faint">{t('identity.import.lastSync')}: </span>
          {lastSync || t('identity.import.never')}
        </p>
        <p>{t('identity.import.groupsSynced', { count: statusQ.data?.groups_synced ?? 0 })}</p>
        {statusQ.data?.last_group_sync ? <p>{t('identity.import.lastGroupSync', { at: statusQ.data.last_group_sync })}</p> : null}
        {inProgress ? <p>{t('identity.import.inProgress')}</p> : null}
        {lastDrift && lastDrift.added + lastDrift.removed > 0 ? (
          <p>{t('identity.import.addedRemoved', { added: lastDrift.added, removed: lastDrift.removed })}</p>
        ) : (
          <p className="text-ink-faint">{t('identity.import.noDrift')}</p>
        )}
      </section>
    </div>
  )
}
