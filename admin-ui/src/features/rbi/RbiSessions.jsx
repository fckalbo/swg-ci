import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ExternalLinkIcon, MonitorSmartphoneIcon, Trash2Icon } from 'lucide-react'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import {
  createRbiSession,
  destroyRbiSession,
  getRbiSessions,
  getRbiStatus,
} from '@/shared/lib/adminApi.js'
import { normalizeRbiOverview, rbiSessionId } from '@/features/reports/lib/rbiCapacity.js'
import { browserOptionsFromImages } from '@/features/rbi/browserOptions.js'

const DURATION_PRESETS = [15, 30, 60]

function formatRemaining(seconds) {
  if (seconds == null) return '—'
  const s = Math.max(0, Number(seconds) || 0)
  const m = Math.floor(s / 60)
  const r = s % 60
  if (m >= 60) {
    const h = Math.floor(m / 60)
    const mm = m % 60
    return `${h}h ${mm}m`
  }
  return `${m}m ${String(r).padStart(2, '0')}s`
}

/**
 * On-demand remote browser: launch a timed isolated session from the admin UI.
 */
export default function RbiSessionsFeature() {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const [url, setUrl] = useState('')
  const [browser, setBrowser] = useState('firefox')
  const [duration, setDuration] = useState('30')
  const [lastCreated, setLastCreated] = useState(null)

  const statusQ = useQuery({
    queryKey: ['rbi-status'],
    queryFn: getRbiStatus,
    refetchInterval: 15_000,
  })
  const sessionsQ = useQuery({
    queryKey: ['rbi-sessions'],
    queryFn: () => getRbiSessions({ includeDestroyed: false }),
    refetchInterval: 10_000,
  })

  const images = statusQ.data?.images || []
  const browserOptions = useMemo(() => browserOptionsFromImages(images), [images])

  const createMut = useMutation({
    mutationFn: async () => {
      const mins = Number(duration) || 30
      const match = browserOptions.find((b) => b.value === browser)
      return createRbiSession({
        url: url.trim() || undefined,
        browser: match?.imageId ? undefined : browser,
        image_id: match?.imageId,
        duration_minutes: mins,
      })
    },
    onSuccess: (data) => {
      setLastCreated(data)
      qc.invalidateQueries({ queryKey: ['rbi-sessions'] })
      qc.invalidateQueries({ queryKey: ['rbi-status'] })
    },
  })

  const destroyMut = useMutation({
    mutationFn: (sessionId) => destroyRbiSession(sessionId),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['rbi-sessions'] })
      qc.invalidateQueries({ queryKey: ['rbi-status'] })
    },
  })

  const sessions = sessionsQ.data?.sessions || []
  const capacity = normalizeRbiOverview(statusQ.data)
  const canLaunch =
    capacity.available && (capacity.remaining ?? 1) > 0 && !createMut.isPending

  function onSubmit(e) {
    e.preventDefault()
    createMut.mutate()
  }

  return (
    <div className="space-y-8">
      <div>
        <h1 className="font-heading flex items-center gap-2 text-2xl font-semibold tracking-tight text-foreground">
          <MonitorSmartphoneIcon className="size-7 shrink-0 opacity-90" aria-hidden />
          {t('rbi.title')}
        </h1>
        <p className="text-muted-foreground mt-1 text-sm">{t('rbi.subtitle')}</p>
      </div>

      {statusQ.data && !capacity.available ? (
        <Alert variant="destructive">
          <AlertTitle>{t('rbi.unavailableTitle')}</AlertTitle>
          <AlertDescription>{t('rbi.unavailableBody')}</AlertDescription>
        </Alert>
      ) : null}

      <div className="grid gap-4 sm:grid-cols-3">
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>{t('rbi.kpiActive')}</CardDescription>
            <CardTitle className="text-2xl">{capacity.active ?? '—'}</CardTitle>
          </CardHeader>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>{t('rbi.kpiCapacity')}</CardDescription>
            <CardTitle className="text-2xl">
              {capacity.maxSessions != null
                ? `${capacity.active} / ${capacity.maxSessions}`
                : '—'}
            </CardTitle>
          </CardHeader>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>{t('rbi.kpiDefault')}</CardDescription>
            <CardTitle className="text-2xl">
              {capacity.defaultDurationMinutes
                ? t('rbi.minutes', { count: capacity.defaultDurationMinutes })
                : '—'}
            </CardTitle>
          </CardHeader>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>{t('rbi.launchTitle')}</CardTitle>
          <CardDescription>{t('rbi.launchDescription')}</CardDescription>
        </CardHeader>
        <CardContent>
          <form className="space-y-4" onSubmit={onSubmit}>
            <div className="space-y-2">
              <Label htmlFor="rbi-url">{t('rbi.urlLabel')}</Label>
              <Input
                id="rbi-url"
                placeholder={t('rbi.urlPlaceholder')}
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                autoComplete="off"
              />
            </div>
            <div className="grid gap-4 sm:grid-cols-2">
              <div className="space-y-2">
                <Label>{t('rbi.browserLabel')}</Label>
                <Select value={browser} onValueChange={setBrowser}>
                  <SelectTrigger>
                    <SelectValue placeholder={t('rbi.browserLabel')} />
                  </SelectTrigger>
                  <SelectContent>
                    {browserOptions.map((b) => (
                      <SelectItem key={b.value} value={b.value}>
                        {b.label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-2">
                <Label>{t('rbi.durationLabel')}</Label>
                <Select value={duration} onValueChange={setDuration}>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {DURATION_PRESETS.map((m) => (
                      <SelectItem key={m} value={String(m)}>
                        {t('rbi.minutes', { count: m })}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            </div>
            <Button type="submit" disabled={!canLaunch}>
              {createMut.isPending ? t('rbi.launching') : t('rbi.launch')}
            </Button>
          </form>
        </CardContent>
      </Card>

      {createMut.isError ? (
        <Alert variant="destructive">
          <AlertTitle>{t('rbi.launchFailed')}</AlertTitle>
          <AlertDescription>
            {typeof createMut.error?.response?.data?.detail === 'string'
              ? createMut.error.response.data.detail
              : createMut.error?.message || t('common.unknownError')}
          </AlertDescription>
        </Alert>
      ) : null}

      {lastCreated?.connect_url ? (
        <Alert>
          <AlertTitle>{t('rbi.readyTitle')}</AlertTitle>
          <AlertDescription className="flex flex-wrap items-center gap-3">
            <span>{t('rbi.readyBody')}</span>
            <Button type="button" asChild size="sm" variant="secondary">
              <a href={lastCreated.connect_url} target="_blank" rel="noreferrer">
                <ExternalLinkIcon className="size-4" />
                {t('rbi.openSession')}
              </a>
            </Button>
          </AlertDescription>
        </Alert>
      ) : null}

      <Card>
        <CardHeader>
          <CardTitle>{t('rbi.activeTitle')}</CardTitle>
          <CardDescription>{t('rbi.activeDescription')}</CardDescription>
        </CardHeader>
        <CardContent>
          {sessionsQ.isLoading ? (
            <p className="text-muted-foreground text-sm">{t('common.loading')}</p>
          ) : sessions.length === 0 ? (
            <p className="text-muted-foreground text-sm">{t('rbi.empty')}</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b text-muted-foreground">
                    <th className="py-2 pr-3 font-medium">{t('rbi.colBrowser')}</th>
                    <th className="py-2 pr-3 font-medium">{t('rbi.colPurpose')}</th>
                    <th className="py-2 pr-3 font-medium">{t('rbi.colUrl')}</th>
                    <th className="py-2 pr-3 font-medium">{t('rbi.colRemaining')}</th>
                    <th className="py-2 pr-3 font-medium">{t('rbi.colActions')}</th>
                  </tr>
                </thead>
                <tbody>
                  {sessions.map((s, idx) => {
                    const sid = rbiSessionId(s)
                    return (
                    <tr key={sid || `row-${idx}`} className="border-b border-border/60">
                      <td className="py-3 pr-3 font-medium">{s.image_name || '—'}</td>
                      <td className="py-3 pr-3 text-xs">
                        {t(`rbi.purpose_${s.purpose || 'admin'}`, { defaultValue: s.purpose || 'admin' })}
                      </td>
                      <td className="py-3 pr-3 max-w-[220px] truncate font-mono text-xs">
                        {s.target_url || t('rbi.noUrl')}
                      </td>
                      <td className="py-3 pr-3 font-mono">{formatRemaining(s.remaining_seconds)}</td>
                      <td className="py-3 pr-3">
                        <div className="flex flex-wrap gap-2">
                          {s.connect_url ? (
                            <Button type="button" asChild size="sm" variant="outline">
                              <a href={s.connect_url} target="_blank" rel="noreferrer">
                                <ExternalLinkIcon className="size-3.5" />
                                {t('rbi.open')}
                              </a>
                            </Button>
                          ) : null}
                          <Button
                            size="sm"
                            variant="destructive"
                            disabled={!sid || destroyMut.isPending}
                            onClick={() => sid && destroyMut.mutate(sid)}
                          >
                            <Trash2Icon className="size-3.5" />
                            {t('rbi.destroy')}
                          </Button>
                        </div>
                      </td>
                    </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
