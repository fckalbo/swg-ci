import { useMutation, useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { ShieldOffIcon } from 'lucide-react'
import { Button } from '@/components/ksar/Button.jsx'
import { Chip } from '@/components/ksar/Chip.jsx'
import { Field } from '@/components/ksar/Field.jsx'
import { MonoText } from '@/components/ksar/MonoText.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import { State } from '@/components/ksar/State.jsx'
import { Table, TableCell, TableFrame, TableHead, TableRow } from '@/components/ksar/Table.jsx'
import { mapPhishCheckVerdict, phishWarningsEnabled } from '@/features/protect/lib/phishState.js'
import { getPhishStatus, postPhishCheck } from '@/shared/lib/adminApi.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'

const panelLinkClass =
  'inline-flex min-h-9 items-center rounded-md border border-seam-strong bg-panel px-3 text-sm font-medium text-ink hover:bg-panel-sunk'

export default function PhishingPage() {
  const { t } = useTranslation('protect')
  const [url, setUrl] = useState('')

  const statusQ = useQuery({
    queryKey: ['admin', 'phish', 'status'],
    queryFn: getPhishStatus,
    refetchInterval: 60_000,
  })

  const checkMut = useMutation({
    mutationFn: () => postPhishCheck({ url: url.trim(), include_html: false }),
  })

  const enabled = phishWarningsEnabled(statusQ.data)
  const patterns = Array.isArray(statusQ.data?.patterns) ? statusQ.data.patterns : []
  const hitCounts = statusQ.data?.hit_counts || {}
  const checkKind = checkMut.data ? mapPhishCheckVerdict(checkMut.data.verdict) : null

  if (statusQ.isError) {
    return (
      <StandardPage title={t('phishing.title')} subtitle={t('phishing.subtitle')}>
        <State
          kind="error"
          title={t('phishing.loadError')}
          actionLabel={t('rules.retry')}
          onAction={() => void statusQ.refetch()}
        >
          {`${formatApiError(statusQ.error)} ${t('phishing.loadErrorKeepsWorking')}`}
        </State>
      </StandardPage>
    )
  }

  if (statusQ.isSuccess && !enabled) {
    return (
      <StandardPage title={t('phishing.title')} subtitle={t('phishing.subtitle')}>
        <div
          className="mx-auto flex max-w-xl flex-col items-center gap-4 rounded-lg border border-seam bg-panel px-6 py-10 text-center"
          data-testid="phishing-off"
        >
          <span className="ksar-arch border border-seam-strong bg-panel-sunk text-ink-slate" aria-hidden>
            <ShieldOffIcon className="size-6" />
          </span>
          <h2 className="text-lg font-semibold text-ink">{t('phishing.offTitle')}</h2>
          <p className="text-sm leading-relaxed text-ink-slate">{t('phishing.offBody')}</p>
          <Link to="/rules" className={panelLinkClass}>
            {t('phishing.openRules')}
          </Link>
        </div>
      </StandardPage>
    )
  }

  return (
    <StandardPage title={t('phishing.title')} subtitle={t('phishing.subtitle')} honesty={t('phishing.honesty')}>
      {statusQ.isPending ? <State kind="skeleton" title={t('phishing.loading')} /> : null}

      {statusQ.isSuccess ? (
        <>
          <div
            className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-seam bg-panel px-4 py-3 text-sm"
            role="status"
          >
            <div className="flex flex-wrap items-center gap-4">
              <span className="flex items-center gap-2">
                <Chip tone="allow">{t('phishing.checkReady')}</Chip>
                <span className="text-ink-slate">{t('phishing.checkLabel')}</span>
              </span>
              <span className="flex items-center gap-2">
                <Chip tone="neutral">{t('phishing.browseComing')}</Chip>
                <span className="text-ink-slate">{t('phishing.browseLabel')}</span>
              </span>
            </div>
            <span className="text-xs text-ink-slate">{t('phishing.warnOnlyNote')}</span>
          </div>

          <div className="grid gap-4 lg:grid-cols-2">
            <section className="flex flex-col gap-3 rounded-lg border border-seam bg-panel p-4">
              <h2 className="text-base font-semibold text-ink">{t('phishing.checkTitle')}</h2>
              <form
                className="flex flex-col gap-3"
                onSubmit={(e) => {
                  e.preventDefault()
                  if (url.trim()) checkMut.mutate()
                }}
              >
                <Field
                  id="phish-url"
                  label={t('phishing.urlLabel')}
                  value={url}
                  onChange={(e) => setUrl(e.target.value)}
                  placeholder={t('phishing.urlPlaceholder')}
                  mono
                />
                <Button type="submit" variant="primary" disabled={!url.trim() || checkMut.isPending}>
                  {checkMut.isPending ? t('phishing.checking') : t('phishing.check')}
                </Button>
              </form>
              {checkMut.isError ? (
                <Notice tone="warning" title={t('phishing.checkFailed')}>
                  {formatApiError(checkMut.error)}
                </Notice>
              ) : null}
              {checkMut.isSuccess && checkMut.data ? (
                <div className="rounded-lg border border-seam bg-panel-sunk p-4">
                  <Chip tone="neutral">
                    {checkKind === 'warn' ? t('phishing.verdictWarn') : t('phishing.verdictMiss')}
                  </Chip>
                  <p className="mt-2 text-sm font-medium text-ink">
                    {checkKind === 'warn' ? t('phishing.warnHeadline') : t('phishing.missHeadline')}
                  </p>
                  <p className="mt-1 text-sm text-ink-slate">
                    {checkKind === 'warn' ? t('phishing.warnBody') : t('phishing.missBody')}
                  </p>
                  <p className="mt-2 text-xs text-ink-slate">
                    {t('phishing.scoreLine', { score: String(checkMut.data.score ?? 0) })}
                  </p>
                </div>
              ) : null}
            </section>

            <section className="rounded-lg border border-seam bg-panel p-4">
              <h2 className="mb-3 text-base font-semibold text-ink">{t('phishing.patternsTitle')}</h2>
              {patterns.length === 0 ? (
                <State kind="empty" title={t('phishing.patternsEmpty')} />
              ) : (
                <Table>
                  <TableFrame label={t('phishing.patternsTitle')}>
                    <TableHead>
                      <TableRow>
                        <TableCell header>{t('phishing.colPattern')}</TableCell>
                        <TableCell header className="text-end">
                          {t('phishing.colWarnings')}
                        </TableCell>
                      </TableRow>
                    </TableHead>
                    <tbody>
                      {patterns.map((p) => (
                        <TableRow key={p.id}>
                          <TableCell>
                            <MonoText host>{p.value || p.id}</MonoText>
                          </TableCell>
                          <TableCell className="text-end">{hitCounts[p.id] ?? 0}</TableCell>
                        </TableRow>
                      ))}
                    </tbody>
                  </TableFrame>
                  <p className="border-t border-seam px-3 py-2 text-xs text-ink-slate">
                    {t('phishing.patternsFooter', { count: patterns.length })}
                  </p>
                </Table>
              )}
            </section>
          </div>
        </>
      ) : null}
    </StandardPage>
  )
}
