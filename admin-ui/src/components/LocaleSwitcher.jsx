import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { GlobeIcon } from 'lucide-react'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { SUPPORTED_LOCALES, localeMeta, normalizeLocale } from '@/i18n/locales.js'
import { isLocalePartial } from '@/i18n/localeCoverage.js'
import { preferencesLanguagePartialBadge } from '@/i18n/preferenceCopy.js'
import { setAppLocale, STORAGE_KEY } from '@/i18n/index.js'
import { api } from '@/shared/lib/api.js'

/** Header language picker — persists to user preferences when authenticated. */
export function LocaleSwitcher() {
  const { i18n, t } = useTranslation()
  const qc = useQueryClient()
  const [locale, setLocaleState] = useState(() => normalizeLocale(i18n.language))
  const current = localeMeta(locale)
  const partialBadge = preferencesLanguagePartialBadge(t)

  useEffect(() => {
    const onLang = (lng) => setLocaleState(normalizeLocale(lng))
    i18n.on('languageChanged', onLang)
    return () => i18n.off('languageChanged', onLang)
  }, [i18n])

  const saveMut = useMutation({
    mutationFn: async (code) => {
      const { data } = await api.put('/api/user/preferences', { locale: code })
      return data?.preferences
    },
    onSuccess: (prefs) => {
      if (prefs) qc.setQueryData(['user', 'preferences'], prefs)
    },
  })

  async function onChange(code) {
    const next = normalizeLocale(code)
    if (!SUPPORTED_LOCALES.some((l) => l.code === next)) return
    await setAppLocale(next)
    setLocaleState(next)
    saveMut.mutate(next, { onError: () => {} })
  }

  return (
    <Select value={locale} onValueChange={(v) => void onChange(v)}>
      <SelectTrigger
        className="h-9 w-[148px] gap-1.5 border-seam bg-panel text-xs text-ink shadow-none dark:bg-panel dark:hover:bg-panel"
        aria-label="Language"
      >
        <GlobeIcon className="size-3.5 shrink-0 text-ink-slate" aria-hidden />
        <SelectValue placeholder={current.native} />
      </SelectTrigger>
      <SelectContent align="end">
        {SUPPORTED_LOCALES.map((loc) => {
          const partial = Boolean(loc.partial) || isLocalePartial(loc.code)
          return (
            <SelectItem key={loc.code} value={loc.code}>
              <span className="mr-2">{loc.flag}</span>
              {loc.native}
              {partial ? ` — ${partialBadge}` : ''}
            </SelectItem>
          )
        })}
      </SelectContent>
    </Select>
  )
}

/** Sync i18n from stored user preferences after login. */
export function I18nSync() {
  const { i18n } = useTranslation()
  const { data: prefs } = useQuery({
    queryKey: ['user', 'preferences'],
    queryFn: async () => (await api.get('/api/user/preferences')).data?.preferences ?? null,
    staleTime: 30_000,
    retry: false,
  })

  useEffect(() => {
    const loc = prefs?.locale
    if (typeof loc !== 'string') return
    try {
      if (localStorage.getItem(STORAGE_KEY)) return
    } catch {
      /* ignore */
    }
    const next = normalizeLocale(loc)
    if (next !== normalizeLocale(i18n.language)) {
      void setAppLocale(next)
    }
  }, [prefs?.locale, i18n.language])

  return null
}
