import { useMutation, useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { getDnsResolvers, postDnsVerify } from '@/shared/lib/adminApi.js'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { formatApiError } from '@/shared/lib/formatApiError.js'

/**
 * Name servers the gateways use (C-04): read-only. The list comes from the host-rendered
 * proxy-dns.json (SWG_PROXY_DNS_RESOLVERS, else the host's upstream resolvers); the console cannot
 * change it, so it shows where it comes from and how to change it, and runs a lookup through it.
 * @param {{ embedded?: boolean }} props When true, omits page-level heading (Settings tab).
 */
export default function DnsResolversFeature({ embedded = false }) {
  const { t } = useTranslation('system')
  const listQ = useQuery({
    queryKey: ['admin', 'network', 'dns'],
    queryFn: () => getDnsResolvers(),
  })

  const [hostname, setHostname] = useState('example.com')
  const [verifyResult, setVerifyResult] = useState(null)

  const verifyMut = useMutation({
    mutationFn: () => postDnsVerify({ hostname: hostname.trim() }),
    onSuccess: (data) => setVerifyResult(data),
    onError: (err) => setVerifyResult({ ok: false, detail: formatApiError(err) }),
  })

  const resolvers = Array.isArray(listQ.data?.resolvers) ? listQ.data.resolvers.map(String) : []

  return (
    <div className={embedded ? 'space-y-6' : 'space-y-8'}>
      {!embedded ? (
        <header>
          <h1 className="font-heading text-2xl font-semibold tracking-tight text-foreground">{t('networkDns.title')}</h1>
          <p className="text-muted-foreground mt-1 text-sm">{t('networkDns.subtitleInForce')}</p>
        </header>
      ) : null}

      <Card>
        <CardHeader>
          <CardTitle>{t('networkDns.inForceTitle')}</CardTitle>
          {listQ.data?.source ? (
            <CardDescription>{t('networkDns.sourceLine', { source: listQ.data.source })}</CardDescription>
          ) : null}
        </CardHeader>
        <CardContent className="space-y-3">
          {listQ.isPending ? <Skeleton className="h-16 w-full" /> : null}
          {listQ.isError ? (
            <Alert variant="destructive">
              <AlertTitle>{t('networkDns.loadError')}</AlertTitle>
              <AlertDescription>{formatApiError(listQ.error)}</AlertDescription>
            </Alert>
          ) : null}
          {resolvers.length ? (
            <ul className="space-y-1 font-mono text-sm">
              {resolvers.map((r) => (
                <li key={r}>{r}</li>
              ))}
            </ul>
          ) : null}
          <Alert>
            <AlertTitle>{t('networkDns.changeTitle')}</AlertTitle>
            <AlertDescription>{t('networkDns.changeBody')}</AlertDescription>
          </Alert>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t('networkDns.testTitle')}</CardTitle>
          <CardDescription>{t('networkDns.testSubtitleInForce')}</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-wrap items-end gap-3">
          <div className="min-w-[200px] flex-1 space-y-2">
            <Label htmlFor="hn">{t('networkDns.hostname')}</Label>
            <Input id="hn" value={hostname} onChange={(e) => setHostname(e.target.value)} />
          </div>
          <Button
            type="button"
            variant="secondary"
            disabled={verifyMut.isPending || !resolvers.length || !hostname.trim()}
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
    </div>
  )
}
