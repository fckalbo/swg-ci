import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { useTheme } from 'next-themes'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { SettingsLeaveGuard } from '../lib/SettingsLeaveGuard.jsx'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { api } from '@/shared/lib/api.js'
import { SUPPORTED_LOCALES } from '@/i18n/locales.js'
import { setAppLocale } from '@/i18n/index.js'
import {
  preferencesConsoleDescription,
  preferencesLanguagePartialBadge,
  preferencesLanguagePartialNote,
} from '@/i18n/preferenceCopy.js'
import { normalizeTheme } from '@/shared/lib/theme.js'

/**
 * User preferences: theme and dashboard auto-refresh interval.
 * @param {{ embedded?: boolean }} props When true, omits page-level heading (Settings tab).
 */
export default function PreferencesFeature({ embedded = false }) {
  const { t } = useTranslation(['common', 'translation'])
  const toast = useToast()
  const qc = useQueryClient()
  const { setTheme } = useTheme()
  const { data, isPending, isError, error } = useQuery({
    queryKey: ['user', 'preferences'],
    queryFn: async () => (await api.get('/api/user/preferences')).data.preferences,
  })

  const [theme, setThemeLocal] = useState('light')
  const [locale, setLocaleLocal] = useState('en-US')
  const [refreshSec, setRefreshSec] = useState(30)
  const [cards, setCards] = useState({
    total_requests: true,
    block_rate: true,
    active_threats: true,
    rbi_sessions: true,
  })

  useEffect(() => {
    if (!data) return
    setThemeLocal(normalizeTheme(data.theme))
    setLocaleLocal(data.locale ?? 'en-US')
    setRefreshSec(data.dashboard_refresh_sec ?? 30)
    setCards({
      total_requests: true,
      block_rate: true,
      active_threats: true,
      rbi_sessions: true,
      ...(data.metric_cards ?? {}),
    })
  }, [data])

  const saveMut = useMutation({
    mutationFn: async (payload) => {
      const { data: out } = await api.put('/api/user/preferences', payload)
      return out.preferences
    },
    onSuccess: (prefs) => {
      qc.setQueryData(['user', 'preferences'], prefs)
      setTheme(normalizeTheme(prefs?.theme))
      const loc = prefs?.locale
      if (typeof loc === 'string') setAppLocale(loc)
      toast(t('settingsAppearance.saved'))
    },
    onError: (err) => toast(t('healthPage.saveFailed', { detail: formatApiError(err) })),
  })

  const payload = useMemo(
    () => ({
      theme,
      locale,
      dashboard_refresh_sec: refreshSec,
      metric_cards: cards,
    }),
    [theme, locale, refreshSec, cards],
  )

  const dirty = useMemo(() => {
    if (!data) return false
    if (normalizeTheme(data.theme) !== theme) return true
    if ((data.locale ?? 'en-US') !== locale) return true
    if ((data.dashboard_refresh_sec ?? 30) !== refreshSec) return true
    const base = { total_requests: true, block_rate: true, active_threats: true, rbi_sessions: true, ...(data.metric_cards ?? {}) }
    return Object.keys(base).some((k) => Boolean(base[k]) !== Boolean(cards[k]))
  }, [data, theme, locale, refreshSec, cards])

  const leaveChanges = useMemo(() => {
    if (!dirty || !data) return []
    const out = []
    if (normalizeTheme(data.theme) !== theme) out.push(t('preferences.theme'))
    if ((data.locale ?? 'en-US') !== locale) out.push(t('preferences.language'))
    if ((data.dashboard_refresh_sec ?? 30) !== refreshSec) out.push(t('preferences.dashboardRefresh'))
    if (Object.keys(cards).some((k) => data.metric_cards?.[k] !== cards[k])) out.push(t('preferences.metricCards'))
    return out
  }, [dirty, data, theme, locale, refreshSec, cards, t])

  function save() {
    saveMut.mutate(payload)
  }

  async function saveAndLeave() {
    await saveMut.mutateAsync(payload)
  }

  return (
    <div className={embedded ? 'space-y-6' : 'space-y-8'}>
      <SettingsLeaveGuard dirty={dirty} changes={leaveChanges} onSaveAndLeave={saveAndLeave} saving={saveMut.isPending} />
      {!embedded ? (
        <div>
          <h1 className="font-heading text-2xl font-semibold tracking-tight text-foreground">{t('preferences.title')}</h1>
          <p className="text-muted-foreground text-sm">{t('preferences.subtitle')}</p>
        </div>
      ) : null}

      {isError ? (
        <Alert variant="destructive">
          <AlertTitle>{t('preferences.loadError')}</AlertTitle>
          <AlertDescription>{error?.message ?? t('common.requestFailed')}</AlertDescription>
        </Alert>
      ) : null}

      {isPending ? <Skeleton className="h-48 w-full" /> : null}

      {!isPending && !isError ? (
        <Card>
          <CardHeader>
            <CardTitle>{t('preferences.consoleTitle')}</CardTitle>
            <CardDescription>{preferencesConsoleDescription(t)}</CardDescription>
          </CardHeader>
          <CardContent className="space-y-6">
            <div className="space-y-2">
              <Label>{t('preferences.theme')}</Label>
              <Select value={theme} onValueChange={setThemeLocal}>
                <SelectTrigger className="w-72" aria-label={t('preferences.theme')}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="light">{t('preferences.themeLight')}</SelectItem>
                  <SelectItem value="dark">{t('preferences.themeDark')}</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-2">
              <Label>{t('preferences.language')}</Label>
              <Select
                value={locale}
                onValueChange={(v) => {
                  setLocaleLocal(v)
                  void setAppLocale(v)
                  // P3: same immediate preference save as the header LocaleSwitcher.
                  void (async () => {
                    try {
                      const { data: out } = await api.put('/api/user/preferences', { locale: v })
                      if (out?.preferences) qc.setQueryData(['user', 'preferences'], out.preferences)
                    } catch {
                      // Local UI already updated; Save can retry.
                    }
                  })()
                }}
              >
                <SelectTrigger className="w-72" aria-label={t('preferences.language')}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {SUPPORTED_LOCALES.map((loc) => (
                    <SelectItem key={loc.code} value={loc.code}>
                      {loc.flag} {loc.native}
                      {loc.partial ? ` — ${preferencesLanguagePartialBadge(t)}` : ''}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <p className="text-muted-foreground text-xs">{preferencesLanguagePartialNote(t)}</p>
            </div>
            <div className="space-y-2">
              <Label>{t('preferences.dashboardRefresh')}</Label>
              <Select
                value={String(refreshSec)}
                onValueChange={(v) => setRefreshSec(Number(v))}
              >
                <SelectTrigger className="w-72" aria-label={t('preferences.dashboardRefresh')}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="0">{t('preferences.refreshManual')}</SelectItem>
                  <SelectItem value="15">{t('preferences.refresh15')}</SelectItem>
                  <SelectItem value="30">{t('preferences.refresh30')}</SelectItem>
                  <SelectItem value="60">{t('preferences.refresh60')}</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-3">
              <Label>{t('preferences.metricCards')}</Label>
              {Object.entries(cards).map(([key, on]) => (
                <label key={key} className="flex cursor-pointer items-center gap-2 text-sm">
                  <input
                    type="checkbox"
                    checked={on}
                    onChange={(e) => setCards((c) => ({ ...c, [key]: e.target.checked }))}
                  />
                  <span className="font-mono text-xs">{key.replace(/_/g, ' ')}</span>
                </label>
              ))}
            </div>
            <Button type="button" onClick={save} disabled={saveMut.isPending}>
              {saveMut.isPending ? t('common.saving') : t('preferences.savePreferences')}
            </Button>
            {saveMut.isError ? (
              <p className="text-destructive text-sm">{saveMut.error?.message ?? t('preferences.saveFailed')}</p>
            ) : null}
            {saveMut.isSuccess ? <p className="text-muted-foreground text-sm">{t('preferences.saved')}</p> : null}
          </CardContent>
        </Card>
      ) : null}
    </div>
  )
}
