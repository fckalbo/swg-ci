import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { getDnsResolvers, postDnsVerify, putDnsResolvers } from '@/shared/lib/adminApi.js'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { formatApiError } from '@/shared/lib/formatApiError.js'

function normalizeRows(resolvers) {
  if (Array.isArray(resolvers) && resolvers.length) {
    return resolvers.map((x) => String(x))
  }
  return ['8.8.8.8']
}

/**
 * Configure upstream DNS resolvers and run live resolution checks.
 * @param {{ embedded?: boolean }} props When true, omits page-level heading (Settings tab).
 */
export default function DnsResolversFeature({ embedded = false }) {
  const { t } = useTranslation('system')
  const qc = useQueryClient()
  const listQ = useQuery({
    queryKey: ['admin', 'network', 'dns'],
    queryFn: () => getDnsResolvers(),
  })

  const [rows, setRows] = useState(['8.8.8.8'])
  const [hostname, setHostname] = useState('example.com')
  const [applyNote, setApplyNote] = useState(null)
  const [verifyResult, setVerifyResult] = useState(null)
  const [dirty, setDirty] = useState(false)
  const [serverDrift, setServerDrift] = useState(false)

  const serverRows = useMemo(() => normalizeRows(listQ.data?.resolvers), [listQ.data])
  const needsApply = useMemo(
    () => !listQ.isPending && !(listQ.data?.resolvers?.length),
    [listQ.data?.resolvers?.length, listQ.isPending],
  )

  useEffect(() => {
    if (!listQ.data) return
    if (dirty) {
      setServerDrift(true)
      return
    }
    setRows(serverRows)
    setServerDrift(false)
  }, [listQ.data, serverRows, dirty])

  const markDirty = () => {
    setDirty(true)
    setServerDrift(false)
  }

  const reloadFromServer = () => {
    setRows(serverRows)
    setDirty(false)
    setServerDrift(false)
  }

  const applyMut = useMutation({
    mutationFn: () => putDnsResolvers({ resolvers: rows.map((x) => x.trim()).filter(Boolean) }),
    onSuccess: (data) => {
      void qc.invalidateQueries({ queryKey: ['admin', 'network', 'dns'] })
      const restarts = data?.envoy_restart
      const ok = Array.isArray(restarts) ? restarts.every((x) => x?.ok !== false) : true
      setApplyNote({
        ok,
        text: ok
          ? t('networkDns.savedOk', { count: data?.resolvers?.length ?? 0 })
          : t('networkDns.savedPartial'),
      })
      setDirty(false)
      setServerDrift(false)
    },
  })

  const verifyMut = useMutation({
    mutationFn: () => postDnsVerify({ hostname: hostname.trim() }),
    onSuccess: (data) => {
      setVerifyResult(data)
    },
    onError: (err) => {
      setVerifyResult({ ok: false, detail: formatApiError(err) })
    },
  })

  function addRow() {
    setRows((prev) => [...prev, ''])
    markDirty()
  }
  function removeRow(i) {
    setRows((prev) => prev.filter((_, j) => j !== i))
    markDirty()
  }
  function setRow(i, v) {
    setRows((prev) => prev.map((x, j) => (j === i ? v : x)))
    markDirty()
  }

  return (
    <div className={embedded ? 'space-y-6' : 'space-y-8'}>
      {!embedded ? (
        <header>
          <h1 className="font-heading text-2xl font-semibold tracking-tight text-foreground">{t('networkDns.title')}</h1>
          <p className="text-muted-foreground mt-1 text-sm">{t('networkDns.subtitle')}</p>
        </header>
      ) : null}

      <Card>
        <CardHeader>
          <CardTitle>{t('networkDns.currentTitle')}</CardTitle>
          <CardDescription>
            {t('networkDns.lastUpdate', { when: listQ.data?.updated_at ? listQ.data.updated_at : t('networkDns.never') })}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {listQ.isPending ? <Skeleton className="h-24 w-full" /> : null}
          {listQ.isError ? (
            <Alert variant="destructive">
              <AlertTitle>{t('networkDns.loadError')}</AlertTitle>
              <AlertDescription>{formatApiError(listQ.error)}</AlertDescription>
            </Alert>
          ) : null}
          {needsApply ? (
            <Alert>
              <AlertTitle>{t('networkDns.notSavedTitle')}</AlertTitle>
              <AlertDescription>{t('networkDns.notSavedBody')}</AlertDescription>
            </Alert>
          ) : null}
          {serverDrift ? (
            <Alert variant="destructive">
              <AlertTitle>{t('networkDns.driftTitle')}</AlertTitle>
              <AlertDescription className="space-y-2">
                <p>{t('networkDns.driftBody')}</p>
                <Button type="button" size="sm" variant="secondary" onClick={reloadFromServer}>
                  {t('networkDns.discardReload')}
                </Button>
              </AlertDescription>
            </Alert>
          ) : null}
          {rows.map((ip, i) => (
            <div key={i} className="flex gap-2">
              <Input value={ip} onChange={(e) => setRow(i, e.target.value)} placeholder="e.g. 8.8.8.8" />
              <Button type="button" variant="outline" size="sm" onClick={() => removeRow(i)}>
                {t('networkDns.remove')}
              </Button>
            </div>
          ))}
          <Button type="button" variant="secondary" size="sm" onClick={addRow}>
            {t('networkDns.add')}
          </Button>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t('networkDns.testTitle')}</CardTitle>
          <CardDescription>{t('networkDns.testSubtitle')}</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-wrap items-end gap-3">
          <div className="min-w-[200px] flex-1 space-y-2">
            <Label htmlFor="hn">{t('networkDns.hostname')}</Label>
            <Input id="hn" value={hostname} onChange={(e) => setHostname(e.target.value)} />
          </div>
          <Button
            type="button"
            variant="secondary"
            disabled={verifyMut.isPending || needsApply}
            onClick={() => verifyMut.mutate()}
          >
            {verifyMut.isPending ? t('networkDns.testing') : t('networkDns.test')}
          </Button>
          {verifyResult ? (
            <Alert className="w-full" variant={verifyResult.ok ? 'default' : 'destructive'}>
              <AlertTitle>{verifyResult.ok ? t('networkDns.answerTitle') : t('networkDns.failTitle')}</AlertTitle>
              <AlertDescription>
                {verifyResult.ok
                  ? (verifyResult.a_records || []).join(', ') || '—'
                  : verifyResult.detail || verifyResult.message || '—'}
              </AlertDescription>
            </Alert>
          ) : null}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t('networkDns.applyTitle')}</CardTitle>
          <CardDescription>{t('networkDns.applySubtitle')}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {applyNote ? (
            <Alert variant={applyNote.ok ? 'default' : 'destructive'}>
              <AlertTitle>{applyNote.ok ? t('networkDns.applied') : t('networkDns.partial')}</AlertTitle>
              <AlertDescription>{applyNote.text}</AlertDescription>
            </Alert>
          ) : null}
          {applyMut.isError ? (
            <Alert variant="destructive">
              <AlertTitle>{t('networkDns.applyFailed')}</AlertTitle>
              <AlertDescription>{formatApiError(applyMut.error)}</AlertDescription>
            </Alert>
          ) : null}
          <Button type="button" disabled={applyMut.isPending} onClick={() => applyMut.mutate()}>
            {applyMut.isPending ? t('networkDns.applying') : t('networkDns.apply')}
          </Button>
        </CardContent>
      </Card>
    </div>
  )
}
