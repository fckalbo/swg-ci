import { useTranslation } from 'react-i18next'
import { cn } from '@/lib/utils'
import { Bdi, formatNumber, formatTime } from '@/shared/ui/Bdi.jsx'

/** Series colour by meaning, never by index and never petrol (spec §2.3 item 5). */
const TONE = {
  neutral: { stroke: 'stroke-ink-slate', bg: 'bg-ink-slate' },
  neutral2: { stroke: 'stroke-ink-faint', bg: 'bg-ink-faint' },
  block: { stroke: 'stroke-block', bg: 'bg-block' },
  safe: { stroke: 'stroke-safe', bg: 'bg-safe' },
  allow: { stroke: 'stroke-allow', bg: 'bg-allow' },
}

const W = 300

/**
 * Small line chart (spec §3.9). `null` points break the line and the gap is labelled
 * "No data HH:MM–HH:MM"; gaps are never interpolated. The plot is always left→right (dir="ltr"),
 * and a visually hidden table carries the same numbers for screen readers.
 *
 * @param {{
 *   series: { id: string, label: string, tone?: keyof typeof TONE, points: [number, number | null][] }[],
 *   gaps?: [number, number][],
 *   bucketSeconds: number,
 *   ariaSummary: string,
 *   height?: number,
 *   timeZone?: string,
 * }} props
 */
export default function TrendMini({ series, gaps = [], bucketSeconds, ariaSummary, height = 96, timeZone }) {
  const { t, i18n } = useTranslation()
  const lang = i18n.language
  const times = series[0]?.points.map((p) => p[0]) ?? []
  const t0 = times[0] ?? 0
  const t1 = times.length ? times[times.length - 1] + bucketSeconds : t0 + bucketSeconds
  let max = 0
  for (const s of series) for (const [, v] of s.points) if (v != null && v > max) max = v
  const H = height
  const x = (ts) => ((ts - t0) / Math.max(1, t1 - t0)) * W
  const y = (v) => H - 4 - (max > 0 ? (v / max) * (H - 8) : 0)
  const fmtT = (ts) => formatTime(ts * 1000, lang, timeZone)

  /** @param {[number, number | null][]} points */
  const pathFor = (points) => {
    let d = ''
    let inRun = false
    for (const [ts, v] of points) {
      if (v == null) {
        inRun = false
        continue
      }
      const px = (x(ts) + bucketSeconds / 2 / Math.max(1, t1 - t0) * W).toFixed(1)
      d += `${inRun ? 'L' : 'M'}${px} ${y(v).toFixed(1)} `
      inRun = true
    }
    return d.trim()
  }

  return (
    <div>
      <div className="mb-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-ink-slate">
        {series.map((s) => {
          const measured = s.points.some(([, v]) => v != null)
          const total = s.points.reduce((a, [, v]) => a + (v ?? 0), 0)
          const tone = TONE[s.tone || 'neutral'] || TONE.neutral
          return (
            <span key={s.id} className="inline-flex items-center gap-1.5">
              <span className={cn('size-2 rounded-full', tone.bg)} aria-hidden />
              {s.label}
              <span className="font-semibold text-ink tabular-nums">
                <Bdi ltr>{measured ? formatNumber(total, lang) : '—'}</Bdi>
              </span>
            </span>
          )
        })}
      </div>
      <svg
        role="img"
        aria-label={ariaSummary}
        dir="ltr"
        viewBox={`0 0 ${W} ${H}`}
        preserveAspectRatio="none"
        className="h-24 w-full overflow-visible"
      >
        <line x1="0" y1={H - 4} x2={W} y2={H - 4} className="stroke-seam" strokeWidth="1" />
        {gaps.map(([from, to]) => (
          <rect
            key={`${from}-${to}`}
            x={Math.max(0, x(from))}
            y="0"
            width={Math.max(0, Math.min(W, x(to)) - Math.max(0, x(from)))}
            height={H - 4}
            className="fill-panel-sunk stroke-ink-faint"
            strokeDasharray="4 3"
            strokeWidth="1"
          />
        ))}
        {series.map((s) => {
          const tone = TONE[s.tone || 'neutral'] || TONE.neutral
          return (
            <path
              key={s.id}
              data-series={s.id}
              d={pathFor(s.points)}
              className={cn('fill-none', tone.stroke)}
              strokeWidth="2"
              vectorEffect="non-scaling-stroke"
              strokeLinejoin="round"
              strokeLinecap="round"
            />
          )
        })}
      </svg>
      <div className="mt-1 flex justify-between text-[0.7rem] text-ink-faint" dir="ltr">
        <Bdi ltr>{times.length ? fmtT(t0) : ''}</Bdi>
        <Bdi ltr>{times.length ? fmtT(times[times.length - 1]) : ''}</Bdi>
      </div>
      {gaps.length ? (
        <ul className="mt-1 space-y-0.5 text-[0.7rem] text-ink-slate">
          {gaps.map(([from, to]) => (
            <li key={`${from}-${to}`}>{t('console.trend.noData', { from: fmtT(from), to: fmtT(to) })}</li>
          ))}
        </ul>
      ) : null}
      <div className="sr-only">
        <table>
          <caption>{t('console.trend.tableCaption')}</caption>
          <thead>
            <tr>
              <th scope="col">{t('console.trend.colTime')}</th>
              {series.map((s) => (
                <th key={s.id} scope="col">
                  {s.label}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {times.map((ts, i) => (
              <tr key={ts}>
                <th scope="row">{fmtT(ts)}</th>
                {series.map((s) => {
                  const v = s.points[i]?.[1]
                  return <td key={s.id}>{v == null ? t('console.trend.noDataCell') : formatNumber(v, lang)}</td>
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}
