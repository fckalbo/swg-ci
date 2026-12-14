import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useAuth } from '@/app/AuthContext.jsx'
import { canPerform } from '@/app/capabilities.js'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Skeleton } from '@/components/ui/skeleton'
import { acknowledgeNotification, getNotificationInbox } from '@/shared/lib/adminApi.js'
import { api } from '@/shared/lib/api.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'

const VIEWS = {
  open: 'open,acknowledged',
  resolved: 'resolved',
}

function severityVariant(severity) {
  if (severity === 'critical') return 'destructive'
  if (severity === 'warning') return 'secondary'
  return 'outline'
}

function formatDuration(seconds, t) {
  if (seconds == null || !Number.isFinite(Number(seconds))) return '—'
  const s = Math.max(0, Math.floor(Number(seconds)))
  const h = Math.floor(s / 3600)
  const m = Math.floor((s % 3600) / 60)
  if (h > 0) return t('notifications.durationHm', { h, m })
  if (m > 0) return t('notifications.durationM', { m })
  return t('notifications.durationS', { s })
}

async function closeNotification(id, reason) {
  const { data } = await api.post(`/admin/notifications/inbox/${encodeURIComponent(id)}/close`, { reason })
  return data
}

/** Y12 open problems inbox — P-l close with reason */
export default function OpenProblemsPanel({ embedded = false }) {
  const { t } = useTranslation()
  const auth = useAuth()
  const canAcknowledge = canPerform(auth, 'alerts.acknowledge')
  const qc = useQueryClient()
  const [view, setView] = useState('open')
  const [closeId, setCloseId] = useState(/** @type {string | null} */ (null))
  const [closeReason, setCloseReason] = useState('')
  const q = useQuery({
    queryKey: ['admin', 'notifications', 'inbox', view],
    queryFn: () => getNotificationInbox(VIEWS[view]),
    refetchInterval: 30_000,
  })
  const ack = useMutation({
    mutationFn: acknowledgeNotification,
    onSuccess: () => qc.invalidateQueries({ queryKey: ['admin', 'notifications', 'inbox'] }),
  })
  const close = useMutation({
    mutationFn: ({ id, reason }) => closeNotification(id, reason),
    onSuccess: () => {
      setCloseId(null)
      setCloseReason('')
      qc.invalidateQueries({ queryKey: ['admin', 'notifications', 'inbox'] })
    },
  })
  const items = q.data?.items ?? []

  return (
    <div className="space-y-4">
      {!embedded ? (
        <div>
          <h1 className="text-2xl font-semibold">{t('notifications.title')}</h1>
          <p className="text-muted-foreground text-sm">{t('notifications.subtitle')}</p>
        </div>
      ) : null}
      <div className="flex gap-2">
        {Object.keys(VIEWS).map((v) => (
          <Button key={v} type="button" size="sm" variant={view === v ? 'default' : 'outline'} onClick={() => setView(v)}>
            {t(`notifications.view_${v}`)}
          </Button>
        ))}
      </div>
      {q.isLoading ? <Skeleton className="h-24 w-full" /> : null}
      {q.isError ? <p className="text-destructive text-sm">{formatApiError(q.error)}</p> : null}
      {ack.isError ? <p className="text-destructive text-sm">{formatApiError(ack.error)}</p> : null}
      {close.isError ? <p className="text-destructive text-sm">{formatApiError(close.error)}</p> : null}
      {!q.isLoading && !items.length ? (
        <p className="text-muted-foreground text-sm">{t(view === 'open' ? 'notifications.emptyOpen' : 'notifications.emptyResolved')}</p>
      ) : null}
      {items.map((it) => (
        <Card key={it.id}>
          <CardHeader className="pb-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <CardTitle className="text-base">{it.title}</CardTitle>
              <div className="flex flex-wrap items-center gap-2">
                <Badge variant={severityVariant(it.severity)}>{t(`notifications.sev_${it.severity}`, it.severity)}</Badge>
                <Badge variant="outline">{t(`notifications.state_${it.state}`, it.state)}</Badge>
                {it.category ? (
                  <Badge variant="outline">{t(`notifications.category_${it.category}`, it.category)}</Badge>
                ) : null}
                {it.source ? (
                  <Badge variant="outline">{t('notifications.sourceChip', { source: it.source })}</Badge>
                ) : null}
              </div>
            </div>
            {it.summary && it.summary !== it.title ? <CardDescription>{it.summary}</CardDescription> : null}
          </CardHeader>
          <CardContent className="space-y-2 text-sm">
            {it.what_to_do ? (
              <p>
                <span className="font-medium">{t('notifications.whatToDo')}: </span>
                {it.what_to_do}
              </p>
            ) : null}
            <p className="text-muted-foreground text-xs">
              {t('notifications.seen', {
                first: it.first_seen ? new Date(it.first_seen).toLocaleString() : '—',
                last: it.last_seen ? new Date(it.last_seen).toLocaleString() : '—',
                count: it.count ?? 1,
              })}
              {it.acked_by ? ` · ${t('notifications.ackedBy', { user: it.acked_by })}` : ''}
            </p>
            {it.state === 'resolved' ? (
              <p className="text-muted-foreground text-xs" data-testid="alert-resolved-meta">
                {t('notifications.resolvedMeta', {
                  start: it.first_seen || it.opened_at
                    ? new Date(it.first_seen || it.opened_at).toLocaleString()
                    : '—',
                  end: it.resolved_at ? new Date(it.resolved_at).toLocaleString() : '—',
                  duration: formatDuration(it.duration_seconds, t),
                  reason: it.cleared_by_itself
                    ? t('notifications.clearedByItself')
                    : it.close_reason || '—',
                })}
              </p>
            ) : null}
            {(it.state === 'open' || it.state === 'acknowledged') && canAcknowledge ? (
              <div className="flex flex-wrap gap-2">
                {it.state === 'open' ? (
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={ack.isPending}
                    onClick={() => ack.mutate(it.id)}
                  >
                    {t('notifications.acknowledge')}
                  </Button>
                ) : null}
                <Button
                  type="button"
                  size="sm"
                  variant="secondary"
                  onClick={() => {
                    setCloseId(it.id)
                    setCloseReason('')
                  }}
                >
                  {t('notifications.closeWithReason')}
                </Button>
              </div>
            ) : null}
            {closeId === it.id ? (
              <div className="space-y-2 rounded-md border p-3" data-testid="alert-close-dialog">
                <label className="block text-sm font-medium" htmlFor={`close-reason-${it.id}`}>
                  {t('notifications.closeReasonLabel')}
                </label>
                <Input
                  id={`close-reason-${it.id}`}
                  value={closeReason}
                  onChange={(e) => setCloseReason(e.target.value)}
                  placeholder={t('notifications.closeReasonPlaceholder')}
                />
                <div className="flex gap-2">
                  <Button
                    type="button"
                    size="sm"
                    disabled={close.isPending || !closeReason.trim()}
                    onClick={() => close.mutate({ id: it.id, reason: closeReason.trim() })}
                  >
                    {t('notifications.closeConfirm')}
                  </Button>
                  <Button type="button" size="sm" variant="ghost" onClick={() => setCloseId(null)}>
                    {t('notifications.closeCancel')}
                  </Button>
                </div>
              </div>
            ) : null}
          </CardContent>
        </Card>
      ))}
    </div>
  )
}
