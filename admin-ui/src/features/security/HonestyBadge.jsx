/**
 * Honesty strip for Security sensor pages — never says "Protected" / "Fully secure".
 * @param {{ tone?: 'ok' | 'warn' | 'bad' | 'idle', title: string, detail?: string }} props
 */
export default function HonestyBadge({ tone = 'idle', title, detail }) {
  const border =
    tone === 'ok'
      ? 'border-emerald-500/40 bg-emerald-500/5'
      : tone === 'warn'
        ? 'border-amber-500/40 bg-amber-500/5'
        : tone === 'bad'
          ? 'border-destructive/40 bg-destructive/5'
          : 'border-border bg-muted/30'
  const titleCls =
    tone === 'ok'
      ? 'text-emerald-700 dark:text-emerald-400'
      : tone === 'warn'
        ? 'text-amber-700 dark:text-amber-400'
        : tone === 'bad'
          ? 'text-destructive'
          : 'text-foreground'

  return (
    <div className={`rounded-md border px-4 py-3 ${border}`}>
      <div className={`text-sm font-medium ${titleCls}`}>{title}</div>
      {detail ? <p className="text-muted-foreground mt-1 text-sm">{detail}</p> : null}
    </div>
  )
}
