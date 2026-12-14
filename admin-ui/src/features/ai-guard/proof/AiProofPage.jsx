import { useCallback, useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useAuth } from '@/app/AuthContext.jsx'
import { Button } from '@/components/ksar/Button.jsx'
import { Chip } from '@/components/ksar/Chip.jsx'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import { State } from '@/components/ksar/State.jsx'
import { Table, TableCell, TableFrame, TableHead, TableRow } from '@/components/ksar/Table.jsx'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import {
  aiGuardKeys,
  getBoxKeyId,
  getChainVerify,
  getDrillRun,
  getHonestyStatus,
  postChainCheckpoint,
  postDrill,
  useChainCheckpoints,
  useDrillRun,
  useDrillRuns,
} from '../api.js'
import { downloadBlob } from '../lib/download.js'

const BASE = '/api/v1/ai-guard'
const POLL_MS = 3000
const POLL_MAX = 40 // 40 polls x 3 s = 120 s
const VERIFY_COMMAND =
  'openssl pkeyutl -verify -pubin -inkey box-public-key.pem -rawin -in report.json -sigfile report.sig'
const DRILL_REASONS = ['drill_key_missing', 'drill_key_invalid', 'drill_path_unverified', 'nothing_sent', 'nothing_inspected']
// The drill's known row hints (sidecar drill.HINT_*), by what the row got; any other hint shows as sent.
const HINT_FOR_GOT = new Set(['blocked_before_guard', 'drill_marker_refused'])
const GOT_VALUES = [
  'blocked', 'reached_sink', 'blocked_before_guard', 'drill_marker_refused', 'not_sent_route_unverified', 'not_checked',
  'recorded_by_policy', 'allowed_by_policy', 'not_checked_by_choice', 'not_inspected', 'not_sent_run_timeout',
]
const STATUS_TONE = { ok: 'allow', fail: 'block', down: 'block', degraded: 'neutral', unknown: 'neutral' }

/** UTC time, the same form the doctor rows use. */
function when(ts) {
  const n = Number(ts)
  if (!Number.isFinite(n) || n <= 0) return '—'
  return new Date(n * 1000).toISOString().replace(/\.\d+Z$/, 'Z')
}

function DoctorRow({ row, t }) {
  if (!row) return <p className="text-[0.8125rem] text-ink-slate">{t('ai.proof.noRow')}</p>
  const status = STATUS_TONE[row.status] ? row.status : 'unknown'
  return (
    <div className="flex flex-wrap items-center gap-3">
      <Chip tone={STATUS_TONE[status]}>{t(`ai.proof.status.${status}`)}</Chip>
      <span className="text-[0.8125rem] text-ink">{row.detail}</span>
    </div>
  )
}

function Section({ title, children }) {
  return (
    <section className="flex flex-col gap-3 rounded-lg border border-seam bg-panel px-4 py-3" aria-label={title}>
      <h2 className="text-sm font-semibold text-ink">{title}</h2>
      {children}
    </section>
  )
}

/** The one-line result of a run, in the doctor row's words. */
function resultLine(run, t) {
  const time = when(run.finished_at)
  const s = run.summary ?? {}
  const reason = DRILL_REASONS.includes(run.error) ? run.error : DRILL_REASONS.includes(s.reason) ? s.reason : null
  if (reason) return t(`ai.proof.drill.reason.${reason}`, { time })
  if (run.error) return t('ai.proof.drill.errorOther', { time, error: String(run.error).slice(0, 64) })
  if (s.ok === true) {
    return t('ai.proof.drill.passed', { time, caught: s.caught ?? 0, sensitive: s.sensitive ?? 0, controls: s.controls ?? 0 })
  }
  return t('ai.proof.drill.failed', { time, leaked: s.leaked ?? 0, failures: s.route_failures ?? 0 })
}

function NotOkRows({ results, t }) {
  const rows = (Array.isArray(results) ? results : []).filter((r) => r && r.ok === false)
  if (rows.length === 0) return null
  return (
    <div className="flex flex-col gap-2">
      <h3 className="text-[0.8125rem] font-medium text-ink">{t('ai.proof.drill.rowsTitle')}</h3>
      <Table>
        <TableFrame label={t('ai.proof.drill.rowsLabel')}>
          <TableHead>
            <tr>
              {['app', 'route', 'payload', 'got'].map((c) => (
                <TableCell header key={c}>{t(`ai.proof.drill.col.${c}`)}</TableCell>
              ))}
            </tr>
          </TableHead>
          <tbody>
            {rows.map((r, i) => (
              <TableRow key={`${r.app}-${r.route}-${r.payload}-${i}`}>
                <TableCell>{r.app ?? '—'}</TableCell>
                <TableCell>{r.route ?? '—'}</TableCell>
                <TableCell>{r.payload ?? '—'}</TableCell>
                <TableCell>
                  <div>{GOT_VALUES.includes(r.got) ? t(`ai.proof.drill.got.${r.got}`) : String(r.got ?? '—')}</div>
                  {r.hint ? (
                    <div className="text-xs text-ink-slate">
                      {HINT_FOR_GOT.has(r.got) ? t(`ai.proof.drill.hint.${r.got}`) : r.hint}
                    </div>
                  ) : null}
                </TableCell>
              </TableRow>
            ))}
          </tbody>
        </TableFrame>
      </Table>
    </div>
  )
}

export default function AiProofPage() {
  const { t } = useTranslation()
  const { canPolicyEdit, canAuditRead } = useAuth()
  const qc = useQueryClient()

  const honestyQ = useQuery({ queryKey: ['admin', 'honesty', 'status'], queryFn: getHonestyStatus })
  const sensors = honestyQ.data?.sensors ?? []
  const rowOf = (id) => sensors.find((s) => s.id === id)

  const runsQ = useDrillRuns(1)
  const last = runsQ.data?.runs?.[0] ?? null
  const runQ = useDrillRun(last?.id)
  // The full check re-hashes the whole chain: it runs only when asked, never on load or on a timer.
  const verifyQ = useMutation({ mutationFn: getChainVerify })
  const cpQ = useChainCheckpoints(60)
  const keyQ = useQuery({ queryKey: ['ai-guard', 'proof', 'key-id'], queryFn: getBoxKeyId })

  // ---- the drill: POST, then poll every 3 s, 120 s at most
  const [drillState, setDrillState] = useState('idle') // idle | starting | running | timeout
  const [drillMsg, setDrillMsg] = useState('')
  const timer = useRef(null)
  const alive = useRef(true)
  useEffect(() => {
    alive.current = true
    return () => {
      alive.current = false
      clearTimeout(timer.current)
    }
  }, [])

  const finishDrill = useCallback(() => {
    setDrillState('idle')
    void qc.invalidateQueries({ queryKey: ['ai-guard', 'drill'] })
    void qc.invalidateQueries({ queryKey: ['admin', 'honesty', 'status'] })
  }, [qc])

  const poll = useCallback(
    (id, n) => {
      timer.current = setTimeout(async () => {
        let done = false
        try {
          const data = await getDrillRun(id)
          done = Boolean(data?.report)
        } catch {
          done = false // a failed poll is not a result: keep waiting until the time is up
        }
        if (!alive.current) return
        if (done) finishDrill()
        else if (n >= POLL_MAX) setDrillState('timeout')
        else poll(id, n + 1)
      }, POLL_MS)
    },
    [finishDrill],
  )

  const startDrill = useMutation({
    mutationFn: postDrill,
    onMutate: () => {
      setDrillMsg('')
      setDrillState('starting')
    },
    onSuccess: (data) => {
      setDrillState('running')
      poll(data.id, 1)
    },
    onError: (error) => {
      setDrillState('idle')
      const code = error?.response?.data?.detail?.code
      setDrillMsg(
        error?.response?.status === 409 && code === 'drill_running'
          ? t('ai.proof.drill.alreadyRunning')
          : `${t('ai.proof.drill.runFailed')} ${formatApiError(error)}`,
      )
    },
  })

  // ---- downloads, through the authenticated client
  const [dlMsg, setDlMsg] = useState('')
  async function save(path, filename) {
    setDlMsg('')
    try {
      await downloadBlob(path, filename)
    } catch (error) {
      setDlMsg(`${t('ai.proof.drill.dlFailed')} ${formatApiError(error)}`)
    }
  }

  // ---- sealing
  const [sealMsg, setSealMsg] = useState('')
  const seal = useMutation({
    mutationFn: postChainCheckpoint,
    onMutate: () => setSealMsg(''),
    onSuccess: (cp) => {
      setSealMsg(cp ? t('ai.proof.record.sealed', { rows: cp.rows, seq: cp.seq_to }) : t('ai.proof.record.nothingNew'))
      void qc.invalidateQueries({ queryKey: aiGuardKeys.checkpoints })
      void qc.invalidateQueries({ queryKey: ['admin', 'honesty', 'status'] })
    },
    onError: (error) => setSealMsg(`${t('ai.proof.record.sealFailed')} ${formatApiError(error)}`),
  })

  const verify = verifyQ.data
  const canCheck = canAuditRead || canPolicyEdit
  const checkpoints = cpQ.data?.checkpoints ?? []
  const busy = drillState === 'starting' || drillState === 'running'

  return (
    <StandardPage title={t('ai.proof.title')} subtitle={t('ai.proof.subtitle')} honesty={t('ai.proof.honesty')}>
      {honestyQ.isError ? (
        <State kind="error" title={t('ai.proof.loadError')} onAction={() => honestyQ.refetch()}>
          {formatApiError(honestyQ.error)}
        </State>
      ) : null}

      <Section title={t('ai.proof.isolation.title')}>
        <DoctorRow row={rowOf('ai_guard_isolation')} t={t} />
      </Section>

      <Section title={t('ai.proof.drill.title')}>
        {/* The doctor row says when the last result is out of date (older than 2 hours) */}
        <DoctorRow row={rowOf('ai_guard_drill')} t={t} />
        {last ? (
          <>
            <p className="text-[0.8125rem] text-ink">{resultLine(last, t)}</p>
            <dl className="grid grid-cols-2 gap-3 text-[0.8125rem] sm:grid-cols-4">
              {[
                ['sent', last.summary?.sent],
                ['caught', last.summary?.caught],
                ['leaked', last.summary?.leaked],
                ['routeFailures', last.summary?.route_failures],
              ].map(([k, v]) => (
                <div key={k}>
                  <dt className="text-ink-slate">{t(`ai.proof.drill.${k}`)}</dt>
                  <dd className="tabular-nums font-medium text-ink">{Number(v ?? 0).toLocaleString('en-US')}</dd>
                </div>
              ))}
            </dl>
            <NotOkRows results={runQ.data?.report?.results} t={t} />
          </>
        ) : (
          <p className="text-[0.8125rem] text-ink-slate" role={runsQ.isPending ? 'status' : undefined}>
            {runsQ.isError
              ? t('ai.proof.drill.unreadable')
              : runsQ.isPending
                ? t('ai.proof.drill.loading')
                : t('ai.proof.drill.none')}
          </p>
        )}

        {canPolicyEdit ? (
          <div className="flex flex-wrap items-center gap-3">
            <Button disabled={busy} onClick={() => startDrill.mutate()}>
              {t('ai.proof.drill.run')}
            </Button>
            {busy ? <span role="status" className="text-[0.8125rem] text-ink-slate">{t('ai.proof.drill.running')}</span> : null}
            {drillState === 'timeout' ? (
              <span role="status" className="text-[0.8125rem] text-ink-slate">{t('ai.proof.drill.stillRunning')}</span>
            ) : null}
            {drillMsg ? <span role="alert" className="text-[0.8125rem] text-block">{drillMsg}</span> : null}
          </div>
        ) : null}

        <div className="flex flex-col gap-2">
          <h3 className="text-[0.8125rem] font-medium text-ink">{t('ai.proof.drill.downloads')}</h3>
          <div className="flex flex-wrap gap-2">
            {last ? (
              <>
                <Button variant="secondary" onClick={() => save(`${BASE}/drill/runs/${encodeURIComponent(last.id)}/report.json`, 'report.json')}>
                  report.json
                </Button>
                <Button variant="secondary" onClick={() => save(`${BASE}/drill/runs/${encodeURIComponent(last.id)}/report.sig`, 'report.sig')}>
                  report.sig
                </Button>
              </>
            ) : null}
            <Button variant="secondary" onClick={() => save(`${BASE}/proof/public-key.pem`, 'box-public-key.pem')}>
              box-public-key.pem
            </Button>
          </div>
          {dlMsg ? <span role="alert" className="text-[0.8125rem] text-block">{dlMsg}</span> : null}
        </div>

        <div className="flex flex-col gap-1">
          <h3 className="text-[0.8125rem] font-medium text-ink">{t('ai.proof.drill.check.title')}</h3>
          <pre dir="ltr" className="overflow-x-auto rounded-md bg-panel-sunk px-3 py-2 text-xs text-ink">{VERIFY_COMMAND}</pre>
          <p className="text-[0.8125rem] text-ink-slate">{t('ai.proof.drill.check.limit')}</p>
        </div>
      </Section>

      <Section title={t('ai.proof.record.title')}>
        <DoctorRow row={rowOf('ai_guard_chain')} t={t} />
        <div className="flex flex-col gap-1">
          <h3 className="text-[0.8125rem] font-medium text-ink">{t('ai.proof.record.lastVerification')}</h3>
          {canCheck ? (
            <div>
              <Button variant="secondary" disabled={verifyQ.isPending} onClick={() => verifyQ.mutate()}>
                {verifyQ.isPending ? t('ai.proof.record.checking') : t('ai.proof.record.checkNow')}
              </Button>
            </div>
          ) : null}
          {verifyQ.isError ? (
            <p className="text-[0.8125rem] text-block">{`${t('ai.proof.record.checkFailed')} ${formatApiError(verifyQ.error)}`}</p>
          ) : verify ? (
            <p className="text-[0.8125rem] text-ink">
              {verify.ok
                ? t('ai.proof.record.noProblems', { rows: verify.rows ?? 0 })
                : t('ai.proof.record.notVerified', {
                    count: verify.issues?.length ?? 0,
                    reason: verify.issues?.[0]?.reason ?? '—',
                    at: Number.isInteger(verify.issues?.[0]?.seq) ? t('ai.proof.record.at', { seq: verify.issues[0].seq }) : '',
                  })}
            </p>
          ) : null}
        </div>

        {canPolicyEdit ? (
          <div className="flex flex-wrap items-center gap-3">
            <Button disabled={seal.isPending} onClick={() => seal.mutate()}>
              {t('ai.proof.record.seal')}
            </Button>
            {sealMsg ? <span role="status" className="text-[0.8125rem] text-ink-slate">{sealMsg}</span> : null}
          </div>
        ) : null}

        <div className="flex flex-col gap-2">
          <h3 className="text-[0.8125rem] font-medium text-ink">{t('ai.proof.record.checkpoints')}</h3>
          {cpQ.isError ? (
            <p role="alert" className="text-[0.8125rem] text-block">{t('ai.proof.record.checkpointsUnreadable')}</p>
          ) : checkpoints.length === 0 && cpQ.isPending ? null : checkpoints.length === 0 ? (
            <p className="text-[0.8125rem] text-ink-slate">{t('ai.proof.record.noCheckpoints')}</p>
          ) : (
            <Table>
              <TableFrame label={t('ai.proof.record.checkpointsLabel')}>
                <TableHead>
                  <tr>
                    {['range', 'rows', 'madeAt', 'files'].map((c) => (
                      <TableCell header key={c}>{t(`ai.proof.record.col.${c}`)}</TableCell>
                    ))}
                  </tr>
                </TableHead>
                <tbody>
                  {checkpoints.map((c) => (
                    <TableRow key={c.seq_to}>
                      <TableCell className="tabular-nums">{c.seq_from}–{c.seq_to}</TableCell>
                      <TableCell className="tabular-nums">{c.rows}</TableCell>
                      <TableCell>{when(c.made_at)}</TableCell>
                      <TableCell>
                        <div className="flex flex-wrap gap-2">
                          <Button variant="ghost" onClick={() => save(`${BASE}/chain/checkpoints/${c.seq_to}/checkpoint.json`, `checkpoint-${c.seq_to}.json`)}>
                            checkpoint.json
                          </Button>
                          <Button variant="ghost" onClick={() => save(`${BASE}/chain/checkpoints/${c.seq_to}/checkpoint.sig`, `checkpoint-${c.seq_to}.sig`)}>
                            checkpoint.sig
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  ))}
                </tbody>
              </TableFrame>
            </Table>
          )}
        </div>

        <div className="flex flex-col gap-1">
          <h3 className="text-[0.8125rem] font-medium text-ink">{t('ai.proof.record.fingerprint')}</h3>
          {keyQ.data ? (
            <code dir="ltr" className="break-all rounded-md bg-panel-sunk px-3 py-2 text-xs text-ink">{keyQ.data}</code>
          ) : (
            <p className="text-[0.8125rem] text-ink-slate">{t('ai.proof.record.fingerprintUnavailable')}</p>
          )}
          <p className="text-[0.8125rem] text-ink-slate">{t('ai.proof.record.fingerprintNote')}</p>
        </div>
      </Section>
    </StandardPage>
  )
}
