import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Loader2Icon } from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { postEdgePolicyRebuild } from '@/shared/lib/adminApi.js'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Skeleton } from '@/components/ui/skeleton'
import { cn } from '@/lib/utils'

/** Legend chip styles — shared sizing between Allow vs block and L1 panels. */
const LEGEND = {
  allow: {
    box: 'border-sky-500/30 bg-sky-500/10',
    dot: 'bg-sky-400 shadow-[0_0_8px_rgba(56,189,248,0.8)]',
    label: 'text-sky-700 dark:text-sky-300/90',
  },
  allowL2: {
    box: 'border-sky-400/35 bg-sky-400/10',
    dot: 'bg-sky-300 shadow-[0_0_8px_rgba(125,211,252,0.8)]',
    label: 'text-sky-600 dark:text-sky-300/80',
  },
  block: {
    box: 'border-red-500/30 bg-red-500/10',
    dot: 'bg-red-500 shadow-[0_0_8px_rgba(239,68,68,0.8)]',
    label: 'text-red-700 dark:text-red-300/90',
  },
}

/**
 * @param {number | undefined} n
 * @param {string} empty
 */
function fmtCount(n, empty) {
  const v = Number(n)
  if (!Number.isFinite(v)) return empty
  return v.toLocaleString()
}

/**
 * @param {Record<string, unknown> | undefined} data
 */
function parseSnapshot(data) {
  const allow = Number(data?.allow_count) || 0
  const block = Number(data?.block_count) || 0
  const scanned = Number(data?.allow_scanned) || 0
  const truncated = Boolean(data?.allow_truncated)
  const cap = Number(data?.snapshot_cap) || scanned
  const inL1 = truncated ? Math.min(scanned, allow) : allow
  const beyondL1 = truncated ? Math.max(0, allow - inL1) : 0
  const ready = Boolean(data?.ready)
  const version = data?.version != null ? String(data.version) : null
  const builtAt = typeof data?.built_at === 'string' ? data.built_at : null
  return { allow, block, scanned, truncated, cap, inL1, beyondL1, ready, version, builtAt }
}

/**
 * @param {{ label: string, value: number, tone: keyof typeof LEGEND, hint?: string, empty: string }} props
 */
function LegendBox({ label, value, tone, hint, empty }) {
  const styles = LEGEND[tone]
  return (
    <div
      className={cn(
        'flex h-[5.25rem] w-full min-w-0 items-start gap-2 rounded-lg border px-3 py-2.5',
        styles.box,
      )}
    >
      <span className={cn('mt-1 size-2.5 shrink-0 rounded-full', styles.dot)} />
      <div className="flex min-h-0 min-w-0 flex-1 flex-col justify-center gap-0.5">
        <p className={cn('truncate text-xs font-medium', styles.label)}>{label}</p>
        <p className="text-foreground truncate text-sm font-semibold tabular-nums">{fmtCount(value, empty)}</p>
        <p
          className={cn(
            'text-muted-foreground min-h-[1.25rem] text-[10px] leading-snug',
            hint ? 'line-clamp-2' : 'invisible',
          )}
          aria-hidden={!hint}
        >
          {hint || empty}
        </p>
      </div>
    </div>
  )
}

/**
 * @param {{ allow: number, block: number }} props
 */
function InventoryDonut({ allow, block }) {
  const { t } = useTranslation()
  const empty = t('common.emptyValue')
  const total = allow + block
  const allowPct = total > 0 ? (allow / total) * 100 : 50

  if (total <= 0) {
    return (
      <p className="text-muted-foreground flex h-52 items-center justify-center text-sm">{t('edgePolicy.noDomains')}</p>
    )
  }

  return (
    <div className="flex flex-col items-center gap-4">
      <div
        className="relative flex size-44 shrink-0 items-center justify-center rounded-full shadow-[0_0_24px_rgba(0,188,235,0.18)]"
        style={{
          background: `conic-gradient(var(--verdict-allow) 0% ${allowPct}%, var(--verdict-block) ${allowPct}% 100%)`,
        }}
        role="img"
        aria-label={t('edgePolicy.ariaAllowBlock', { allow: fmtCount(allow, empty), block: fmtCount(block, empty) })}
      >
        <div className="bg-card flex size-28 flex-col items-center justify-center rounded-full border border-border/60 shadow-inner">
          <span className="text-muted-foreground text-[10px] font-medium uppercase tracking-wider">{t('edgePolicy.total')}</span>
          <span className="text-foreground text-2xl font-semibold tabular-nums">{fmtCount(total, empty)}</span>
        </div>
      </div>
      <div className="grid w-full grid-cols-2 items-stretch gap-3 text-sm">
        <LegendBox label={t('edgePolicy.allow')} value={allow} tone="allow" empty={empty} />
        <LegendBox label={t('edgePolicy.block')} value={block} tone="block" empty={empty} />
      </div>
    </div>
  )
}

/**
 * @param {{ inL1: number, beyondL1: number, allow: number, cap: number, truncated: boolean }} props
 */
function L1AllocationPanel({ inL1, beyondL1, allow, cap, truncated }) {
  const { t } = useTranslation()
  const empty = t('common.emptyValue')
  const l1Pct = allow > 0 ? Math.min(100, (inL1 / allow) * 100) : 0
  const beyondPct = allow > 0 ? Math.min(100 - l1Pct, (beyondL1 / allow) * 100) : 0

  if (allow <= 0) {
    return <p className="text-muted-foreground flex h-52 items-center justify-center text-sm">{t('edgePolicy.noAllowDomains')}</p>
  }

  return (
    <div className="flex h-full flex-col justify-center gap-5">
      <div className="space-y-2">
        <div className="flex justify-between text-xs">
          <span className="text-foreground">{t('edgePolicy.inL1FastPath')}</span>
          <span className="font-medium tabular-nums text-sky-600 dark:text-sky-400">{l1Pct.toFixed(1)}%</span>
        </div>
        <div className="bg-muted h-4 overflow-hidden rounded-full ring-1 ring-border/60">
          <div
            className="h-full rounded-full bg-gradient-to-r from-sky-600 to-sky-400 transition-all duration-700 ease-out"
            style={{ width: `${l1Pct}%` }}
          />
        </div>
        {truncated && beyondPct > 0 ? (
          <div className="bg-muted/80 h-3 overflow-hidden rounded-full">
            <div
              className="h-full rounded-full bg-gradient-to-r from-sky-400 to-sky-300 transition-all duration-700 ease-out"
              style={{ width: `${beyondPct}%` }}
            />
          </div>
        ) : null}
        <p className="text-muted-foreground text-xs tabular-nums">
          {t('edgePolicy.domainsOfCap', {
            inL1: fmtCount(inL1, empty),
            allow: fmtCount(allow, empty),
            cap: fmtCount(cap, empty),
          })}
        </p>
      </div>

      <div className="grid w-full grid-cols-2 items-stretch gap-3 text-sm">
        <LegendBox
          label={t('edgePolicy.inL1Snapshot')}
          value={inL1}
          tone="allow"
          hint={t('edgePolicy.inL1Hint')}
          empty={empty}
        />
        <LegendBox
          label={t('edgePolicy.beyondL1Cap')}
          value={beyondL1}
          tone={truncated ? 'allowL2' : 'allow'}
          hint={truncated ? t('edgePolicy.beyondL1HintTruncated') : t('edgePolicy.beyondL1HintFull')}
          empty={empty}
        />
      </div>

      {truncated ? (
        <p className="text-muted-foreground text-xs leading-relaxed">
          {t('edgePolicy.truncatedDetail', {
            beyond: fmtCount(beyondL1, empty),
            inL1: fmtCount(inL1, empty),
          })}
        </p>
      ) : (
        <p className="text-muted-foreground text-xs leading-relaxed">{t('edgePolicy.fullDetail')}</p>
      )}
    </div>
  )
}

/**
 * Edge policy snapshot inventory (static manifest, not live traffic).
 */
export default function EdgePolicySnapshotCard({ data, isLoading = false, isError = false, error }) {
  const { t } = useTranslation()
  const [showRaw, setShowRaw] = useState(false)
  const [toast, setToast] = useState('')
  const [toastTone, setToastTone] = useState('success')
  const qc = useQueryClient()
  const snap = useMemo(() => parseSnapshot(data), [data])

  const rebuildMut = useMutation({
    mutationFn: () => postEdgePolicyRebuild({ sync: true }),
    onSuccess: (result) => {
      const skipped = result?.skipped === true
      setToastTone(skipped ? 'warn' : 'success')
      setToast(
        skipped
          ? t('edgePolicy.rebuildSkipped', { reason: result?.reason ?? 'unknown' })
          : t('edgePolicy.rebuildSuccess'),
      )
      void qc.invalidateQueries({ queryKey: ['admin', 'edge-policy', 'status'] })
    },
    onError: (err) => {
      setToastTone('error')
      const detail = err?.response?.data?.detail
      setToast(typeof detail === 'string' ? detail : err?.message || t('edgePolicy.rebuildRequestFailed'))
    },
  })

  useEffect(() => {
    if (!toast) return undefined
    const timer = window.setTimeout(() => setToast(''), 8000)
    return () => window.clearTimeout(timer)
  }, [toast])

  return (
    <Card className="border-border/80 overflow-hidden">
      <CardHeader className="border-b border-border/50 pb-4">
        <CardTitle>{t('edgePolicy.title')}</CardTitle>
        <CardDescription>{t('edgePolicy.subtitle')}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-5 pt-5">
        {toast ? (
          <Alert
            className={cn(
              toastTone === 'success' && 'border-sky-500/40 bg-sky-500/10',
              toastTone === 'warn' && 'border-sky-400/40 bg-sky-400/10',
              toastTone === 'error' && 'border-destructive/40 bg-destructive/10',
            )}
          >
            <AlertTitle>{toastTone === 'error' ? t('edgePolicy.rebuildFailed') : t('edgePolicy.rebuild')}</AlertTitle>
            <AlertDescription>{toast}</AlertDescription>
          </Alert>
        ) : null}

        {isLoading ? <Skeleton className="h-64 w-full rounded-xl" /> : null}

        {isError ? (
          <Alert variant="destructive">
            <AlertTitle>{t('edgePolicy.loadError')}</AlertTitle>
            <AlertDescription>
              {error?.response?.data?.detail || error?.message || t('common.unknownError')}
            </AlertDescription>
          </Alert>
        ) : null}

        {!isLoading && !isError && data ? (
          <>
            <div className="flex flex-wrap items-center gap-2">
              <Badge
                className={cn(
                  snap.ready
                    ? 'border-sky-500/40 bg-sky-500/15 text-sky-700 dark:text-sky-300'
                    : 'border-destructive/40 bg-destructive/15 text-destructive',
                )}
              >
                {snap.ready ? t('edgePolicy.ready') : t('edgePolicy.notReady')}
              </Badge>
              {snap.truncated ? (
                <Badge variant="outline" className="border-sky-400/50 text-sky-700 dark:text-sky-400">
                  {t('edgePolicy.l1Truncated')}
                </Badge>
              ) : (
                <Badge variant="outline" className="border-sky-500/30 text-muted-foreground">
                  {t('edgePolicy.fullL1Coverage')}
                </Badge>
              )}
              {snap.version ? <span className="text-muted-foreground font-mono text-xs">v{snap.version}</span> : null}
              {snap.builtAt ? (
                <span className="text-muted-foreground text-xs">· {new Date(snap.builtAt).toLocaleString()}</span>
              ) : null}
            </div>

            <div className="grid gap-6 md:grid-cols-2">
              <section className="bg-muted/30 rounded-xl border border-border/60 p-5">
                <h3 className="text-foreground mb-1 text-sm font-semibold">{t('edgePolicy.allowVsBlock')}</h3>
                <p className="text-muted-foreground mb-4 text-xs">{t('edgePolicy.allowVsBlockHint')}</p>
                <InventoryDonut allow={snap.allow} block={snap.block} />
              </section>

              <section className="bg-muted/30 rounded-xl border border-border/60 p-5">
                <h3 className="text-foreground mb-1 text-sm font-semibold">{t('edgePolicy.l1Allocation')}</h3>
                <p className="text-muted-foreground mb-4 text-xs">{t('edgePolicy.l1AllocationHint')}</p>
                <L1AllocationPanel
                  inL1={snap.inL1}
                  beyondL1={snap.beyondL1}
                  allow={snap.allow}
                  cap={snap.cap}
                  truncated={snap.truncated}
                />
              </section>
            </div>

            <div className="border-t border-border/50 pt-3">
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="text-muted-foreground h-8 px-2 text-xs"
                onClick={() => setShowRaw((v) => !v)}
              >
                {showRaw ? t('edgePolicy.hideRawJson') : t('edgePolicy.showRawJson')}
              </Button>
              {showRaw ? (
                <pre className="bg-muted/80 mt-2 max-h-48 overflow-auto rounded-md p-3 text-xs">
                  {JSON.stringify(data, null, 2)}
                </pre>
              ) : null}
            </div>
          </>
        ) : null}

        <Button
          type="button"
          variant="outline"
          className="w-full sm:w-auto"
          disabled={rebuildMut.isPending || isLoading}
          onClick={() => rebuildMut.mutate()}
        >
          {rebuildMut.isPending ? (
            <>
              <Loader2Icon className="mr-2 size-4 animate-spin" aria-hidden />
              {t('edgePolicy.compiling')}
            </>
          ) : (
            t('edgePolicy.rebuildNow')
          )}
        </Button>
      </CardContent>
    </Card>
  )
}
