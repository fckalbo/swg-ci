import { useEffect, useId, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { SearchIcon } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { api } from '@/shared/lib/api.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'

const SEARCH_TIMEOUT_MS = 3000

/**
 * Top-bar search. "/" focuses it. Results come from the existing /api/search endpoint.
 * P-h: ends in "No results" or an error within 3 s; Enter opens the first result.
 */
export default function ShellSearch() {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const listId = useId()
  const inputRef = useRef(null)
  const [q, setQ] = useState('')
  const [open, setOpen] = useState(false)

  useEffect(() => {
    function onKey(event) {
      if (event.key !== '/' || event.metaKey || event.ctrlKey || event.altKey) return
      const el = document.activeElement
      const tag = el?.tagName
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || el?.isContentEditable) return
      event.preventDefault()
      inputRef.current?.focus()
      setOpen(true)
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  const search = useQuery({
    queryKey: ['global-search', q],
    queryFn: async ({ signal }) => {
      const controller = new AbortController()
      const timer = setTimeout(() => controller.abort(), SEARCH_TIMEOUT_MS)
      const onAbort = () => controller.abort()
      signal?.addEventListener?.('abort', onAbort)
      try {
        const { data } = await api.get('/api/search', {
          params: { q: q.trim() },
          signal: controller.signal,
          timeout: SEARCH_TIMEOUT_MS,
        })
        return data
      } catch (err) {
        if (controller.signal.aborted || err?.code === 'ECONNABORTED' || err?.name === 'CanceledError') {
          const timeoutErr = new Error('search_timeout')
          timeoutErr.code = 'search_timeout'
          throw timeoutErr
        }
        throw err
      } finally {
        clearTimeout(timer)
        signal?.removeEventListener?.('abort', onAbort)
      }
    },
    enabled: open && q.trim().length >= 1,
    staleTime: 5_000,
    retry: false,
  })

  const groups = search.data?.groups ?? []
  const firstHref = groups.flatMap((g) => g.items ?? []).find((item) => item?.href)?.href

  function go(href) {
    setOpen(false)
    setQ('')
    if (href) navigate(href)
  }

  return (
    <div className="relative hidden w-full md:block">
      <label htmlFor="ksar-search" className="sr-only">
        {t('shell.searchLabel')}
      </label>
      <SearchIcon className="pointer-events-none absolute start-3 top-1/2 size-4 -translate-y-1/2 text-ink-faint" aria-hidden />
      <input
        ref={inputRef}
        id="ksar-search"
        type="search"
        role="combobox"
        aria-expanded={open}
        aria-controls={listId}
        aria-autocomplete="list"
        placeholder={t('shell.searchPlaceholder')}
        value={q}
        onChange={(event) => {
          setQ(event.target.value)
          setOpen(true)
        }}
        onFocus={() => setOpen(true)}
        onKeyDown={(event) => {
          if (event.key === 'Escape') {
            setOpen(false)
            inputRef.current?.blur()
          }
          if (event.key === 'Enter') {
            event.preventDefault()
            if (firstHref) go(firstHref)
          }
        }}
        className="h-9 w-full rounded-md border border-seam-strong bg-panel pe-10 ps-9 text-sm text-ink placeholder:text-ink-faint focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-petrol"
      />
      <kbd className="pointer-events-none absolute end-2 top-1/2 hidden -translate-y-1/2 rounded border border-seam px-1.5 py-0.5 font-sans text-[10px] text-ink-faint sm:inline">
        /
      </kbd>
      {open ? (
        <div
          id={listId}
          role="listbox"
          aria-label={t('shell.searchLabel')}
          className="absolute inset-x-0 top-[calc(100%+4px)] z-30 max-h-80 overflow-y-auto rounded-lg border border-seam bg-panel py-1 text-sm text-ink shadow-[var(--shadow-dialog)]"
        >
          {q.trim().length < 1 ? (
            <p className="px-3 py-2 text-ink-slate">{t('shell.searchType')}</p>
          ) : search.isFetching ? (
            <p className="px-3 py-2 text-ink-slate">{t('shell.searching')}</p>
          ) : search.isError ? (
            <p className="px-3 py-2 text-block" role="alert">
              {search.error?.code === 'search_timeout'
                ? t('shell.searchFailed')
                : formatApiError(search.error) || t('shell.searchFailed')}
            </p>
          ) : groups.length === 0 ? (
            <p className="px-3 py-2 text-ink-slate">{t('shell.searchEmpty')}</p>
          ) : (
            groups.map((group) => (
              <div key={group.id} className="py-1">
                <p className="px-3 py-1 text-xs font-medium text-ink-slate">{group.label}</p>
                {(group.items ?? []).map((item, index) => {
                  const label = resultLabel(group.id, item)
                  return (
                    <button
                      key={`${group.id}-${index}`}
                      type="button"
                      role="option"
                      className="block w-full px-3 py-1.5 text-start hover:bg-petrol-wash focus-visible:outline focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-petrol"
                      onClick={() => go(item.href || '/')}
                    >
                      {label}
                    </button>
                  )
                })}
              </div>
            ))
          )}
        </div>
      ) : null}
    </div>
  )
}

/**
 * @param {string} groupId
 * @param {Record<string, unknown>} item
 */
function resultLabel(groupId, item) {
  if (groupId === 'policies') return `${item.kind}: ${item.value}`
  if (groupId === 'audit') return `${item.action} · ${item.user_id ?? ''} · #${item.seq ?? ''}`
  if (groupId === 'scripts') return `${item.name} — ${item.description ?? ''}`
  return String(item.label || item.name || item.value || item.href || '')
}
