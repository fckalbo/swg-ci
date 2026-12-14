import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { LockIcon } from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { getNotificationPreferences, saveNotificationPreferences } from '@/shared/lib/adminApi.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { SettingsLeaveGuard } from '../lib/SettingsLeaveGuard.jsx'

const FREQS = ['immediate', 'hourly', 'daily', 'weekly', 'off']
const DAYS = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun']
const selectClass = 'border-input bg-background h-8 rounded-md border px-2 text-sm'

/**
 * Settings › Notifications (P4-a, founder pack doc 21): each admin picks how often they hear about each
 * kind of problem. System is always immediate; the server enforces that too.
 */
export default function HowOftenPanel({ embedded = false }) {
  const { t } = useTranslation()
  const toast = useToast()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['notification-preferences'], queryFn: getNotificationPreferences })
  const [draft, setDraft] = useState(null)

  useEffect(() => {
    if (q.data && !draft) setDraft(q.data)
  }, [q.data, draft])

  const save = useMutation({
    mutationFn: saveNotificationPreferences,
    onSuccess: (data) => {
      // P-i: PUT omits GET-only fields (category_order / frequencies). Merge into the cache
      // first, then setDraft from that merged object so dirty clears after Saved.
      qc.setQueryData(['notification-preferences'], (old) => {
        const next = { ...(old || {}), ...data }
        setDraft(next)
        return next
      })
      toast(t('notifPrefs.saved'))
    },
    onError: (err) => toast(t('healthPage.saveFailed', { detail: formatApiError(err) })),
  })

  const dirty = useMemo(() => {
    if (!draft || !q.data) return false
    // Compare preference fields only — ignore GET-only catalog helpers if they diverge.
    const pick = (o) => ({
      email: o.email,
      categories: o.categories,
      daily_time: o.daily_time,
      weekly_day: o.weekly_day,
      lang: o.lang,
      quiet_hours: o.quiet_hours,
    })
    return JSON.stringify(pick(draft)) !== JSON.stringify(pick(q.data))
  }, [draft, q.data])
  const leaveChanges = useMemo(() => (dirty ? [t('notifPrefs.title')] : []), [dirty, t])

  if (q.isLoading || (!draft && !q.error)) return <Skeleton className="h-64 w-full" />
  if (q.error) {
    return (
      <Alert variant="destructive">
        <AlertDescription>{formatApiError(q.error)}</AlertDescription>
      </Alert>
    )
  }

  const order = q.data?.category_order || Object.keys(draft.categories)
  const setCat = (id, frequency) =>
    setDraft((d) => ({ ...d, categories: { ...d.categories, [id]: { ...d.categories[id], frequency } } }))

  return (
    <div className="space-y-4">
      <SettingsLeaveGuard
        dirty={Boolean(dirty)}
        changes={leaveChanges}
        onSaveAndLeave={() => save.mutateAsync(draft)}
        saving={save.isPending}
      />
      <Card>
        <CardHeader>
          <CardTitle>{t('notifPrefs.title')}</CardTitle>
          <CardDescription>{t('notifPrefs.subtitle')}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-1">
          {order.map((id) => {
            const c = draft.categories[id]
            if (!c) return null
            return (
              <div key={id} className="flex flex-wrap items-center justify-between gap-3 border-b py-2.5 last:border-0">
                <div className="min-w-0">
                  <div className="text-sm font-medium">{t(`notifPrefs.cat.${id}`, id)}</div>
                  <div className="text-muted-foreground text-xs">{t(`notifPrefs.catHint.${id}`, '')}</div>
                </div>
                {c.locked ? (
                  <span className="text-muted-foreground inline-flex items-center gap-1.5 text-sm">
                    <LockIcon className="size-3.5" aria-hidden />
                    {t('notifPrefs.alwaysImmediate')}
                  </span>
                ) : (
                  <select
                    className={selectClass}
                    value={c.frequency}
                    aria-label={t(`notifPrefs.cat.${id}`, id)}
                    onChange={(e) => setCat(id, e.target.value)}
                  >
                    {FREQS.map((f) => (
                      <option key={f} value={f}>
                        {t(`notifPrefs.freq.${f}`, f)}
                      </option>
                    ))}
                  </select>
                )}
              </div>
            )
          })}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t('notifPrefs.whenTitle')}</CardTitle>
        </CardHeader>
        <CardContent className="grid gap-4 sm:grid-cols-2">
          <div className="space-y-1.5 sm:col-span-2">
            <Label htmlFor="np-email">{t('notifPrefs.email')}</Label>
            <Input
              id="np-email"
              type="email"
              value={draft.email || ''}
              placeholder="it-admin@company.com"
              onChange={(e) => setDraft((d) => ({ ...d, email: e.target.value }))}
            />
            <p className="text-muted-foreground text-xs">
              {t('notifPrefs.emailHint')}
            </p>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="np-lang">{t('notifPrefs.lang')}</Label>
            <select
              id="np-lang"
              className={`${selectClass} w-full`}
              value={draft.lang || 'en'}
              onChange={(e) => setDraft((d) => ({ ...d, lang: e.target.value }))}
            >
              <option value="en">English</option>
              <option value="fr">Français</option>
            </select>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="np-daily">{t('notifPrefs.dailyTime')}</Label>
            <Input
              id="np-daily"
              type="time"
              value={draft.daily_time}
              onChange={(e) => setDraft((d) => ({ ...d, daily_time: e.target.value }))}
            />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="np-week">{t('notifPrefs.weeklyDay')}</Label>
            <select
              id="np-week"
              className={`${selectClass} w-full`}
              value={draft.weekly_day}
              onChange={(e) => setDraft((d) => ({ ...d, weekly_day: e.target.value }))}
            >
              {DAYS.map((d) => (
                <option key={d} value={d}>
                  {t(`notifPrefs.day.${d}`, d)}
                </option>
              ))}
            </select>
          </div>
          <div className="space-y-2 sm:col-span-2">
            <label className="flex items-center gap-2 text-sm">
              <input
                type="checkbox"
                checked={draft.quiet_hours.enabled}
                onChange={(e) => setDraft((d) => ({ ...d, quiet_hours: { ...d.quiet_hours, enabled: e.target.checked } }))}
              />
              {t('notifPrefs.quiet')}
            </label>
            {draft.quiet_hours.enabled ? (
              <div className="flex items-center gap-2">
                <Input
                  type="time"
                  className="w-32"
                  aria-label={t('notifPrefs.quietFrom')}
                  value={draft.quiet_hours.start}
                  onChange={(e) => setDraft((d) => ({ ...d, quiet_hours: { ...d.quiet_hours, start: e.target.value } }))}
                />
                <span className="text-muted-foreground text-sm">→</span>
                <Input
                  type="time"
                  className="w-32"
                  aria-label={t('notifPrefs.quietTo')}
                  value={draft.quiet_hours.end}
                  onChange={(e) => setDraft((d) => ({ ...d, quiet_hours: { ...d.quiet_hours, end: e.target.value } }))}
                />
              </div>
            ) : null}
          </div>
        </CardContent>
      </Card>

      <div className="flex items-center gap-3">
        <Button onClick={() => save.mutate(draft)} disabled={save.isPending}>
          {save.isPending ? t('notifPrefs.saving') : t('notifPrefs.save')}
        </Button>
      </div>
    </div>
  )
}
