import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useMemo, useState } from 'react'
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
          ? `Saved ${data?.resolvers?.length ?? 0} resolver(s). Envoy restart calls completed (see response).`
          : 'Saved to Redis; one or more Envoy restart attempts reported failure (check sidecar logs).',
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
          <h1 className="font-heading text-2xl font-semibold tracking-tight text-foreground">DNS resolvers</h1>
          <p className="text-muted-foreground mt-1 text-sm">
            Store resolver IPs in Redis (<code className="text-xs">swg:dns_resolvers</code>) for operator tooling and
            verification. Applying changes triggers an Envoy admin <code className="text-xs">POST /restart</code> on each
            configured admin URL (see <code className="text-xs">ENVOY_ADMIN_URLS</code>).
          </p>
        </header>
      ) : null}

      <Card>
        <CardHeader>
          <CardTitle>Current configuration</CardTitle>
          <CardDescription>
            Last update: {listQ.data?.updated_at ? listQ.data.updated_at : '—'}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {listQ.isPending ? <Skeleton className="h-24 w-full" /> : null}
          {listQ.isError ? (
            <Alert variant="destructive">
              <AlertTitle>Could not load</AlertTitle>
              <AlertDescription>{formatApiError(listQ.error)}</AlertDescription>
            </Alert>
          ) : null}
          {needsApply ? (
            <Alert>
              <AlertTitle>Resolvers not saved yet</AlertTitle>
              <AlertDescription>
                The list below is only in the browser until you click <strong>Apply changes</strong>. Test resolution
                reads from Redis and will fail until then.
              </AlertDescription>
            </Alert>
          ) : null}
          {serverDrift ? (
            <Alert variant="destructive">
              <AlertTitle>Server resolvers changed</AlertTitle>
              <AlertDescription className="space-y-2">
                <p>
                  Saved resolver list was refreshed while you have unsaved edits. Your local rows are unchanged until
                  you reload or apply.
                </p>
                <Button type="button" size="sm" variant="secondary" onClick={reloadFromServer}>
                  Discard my edits and reload
                </Button>
              </AlertDescription>
            </Alert>
          ) : null}
          {rows.map((ip, i) => (
            <div key={i} className="flex gap-2">
              <Input value={ip} onChange={(e) => setRow(i, e.target.value)} placeholder="e.g. 8.8.8.8" />
              <Button type="button" variant="outline" size="sm" onClick={() => removeRow(i)}>
                Remove
              </Button>
            </div>
          ))}
          <Button type="button" variant="secondary" size="sm" onClick={addRow}>
            Add resolver
          </Button>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Test resolution</CardTitle>
          <CardDescription>Uses resolvers already saved in Redis (run Apply after editing).</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-wrap items-end gap-3">
          <div className="min-w-[200px] flex-1 space-y-2">
            <Label htmlFor="hn">Hostname</Label>
            <Input id="hn" value={hostname} onChange={(e) => setHostname(e.target.value)} />
          </div>
          <Button
            type="button"
            variant="secondary"
            disabled={verifyMut.isPending || needsApply}
            onClick={() => verifyMut.mutate()}
          >
            {verifyMut.isPending ? 'Querying…' : 'Test resolution'}
          </Button>
          {verifyResult ? (
            <Alert className="w-full" variant={verifyResult.ok ? 'default' : 'destructive'}>
              <AlertTitle>{verifyResult.ok ? 'DNS answer' : 'Lookup failed'}</AlertTitle>
              <AlertDescription>
                {verifyResult.ok
                  ? (verifyResult.a_records || []).join(', ') || 'no A records'
                  : verifyResult.detail || verifyResult.message || 'error'}
              </AlertDescription>
            </Alert>
          ) : null}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Apply changes</CardTitle>
          <CardDescription>Writes Redis and attempts Envoy hot restart.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {applyNote ? (
            <Alert variant={applyNote.ok ? 'default' : 'destructive'}>
              <AlertTitle>{applyNote.ok ? 'Applied' : 'Partial apply'}</AlertTitle>
              <AlertDescription>{applyNote.text}</AlertDescription>
            </Alert>
          ) : null}
          {applyMut.isError ? (
            <Alert variant="destructive">
              <AlertTitle>Apply failed</AlertTitle>
              <AlertDescription>{formatApiError(applyMut.error)}</AlertDescription>
            </Alert>
          ) : null}
          <Button type="button" disabled={applyMut.isPending} onClick={() => applyMut.mutate()}>
            {applyMut.isPending ? 'Applying…' : 'Apply changes'}
          </Button>
        </CardContent>
      </Card>
    </div>
  )
}
