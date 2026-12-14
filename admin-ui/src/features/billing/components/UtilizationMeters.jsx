import { cn } from '@/lib/utils'

/**
 * @param {{ label: string, active: number, max: number, tone?: 'primary' | 'secondary' }} props
 */
function MeterBar({ label, active, max, tone = 'primary' }) {
  const safeMax = Math.max(1, Number(max) || 1)
  const safeActive = Math.max(0, Number(active) || 0)
  const pct = Math.min(100, Math.round((safeActive / safeMax) * 100))
  const barTone =
    tone === 'secondary'
      ? 'bg-amber-500 dark:bg-amber-400'
      : pct >= 90
        ? 'bg-destructive'
        : pct >= 70
          ? 'bg-amber-500 dark:bg-amber-400'
          : 'bg-emerald-500 dark:bg-emerald-400'

  return (
    <div className="space-y-2">
      <div className="flex items-baseline justify-between gap-2 text-sm">
        <span className="text-foreground font-medium">{label}</span>
        <span className="text-muted-foreground tabular-nums">
          {safeActive.toLocaleString()} / {safeMax.toLocaleString()}
        </span>
      </div>
      <div className="bg-muted relative h-2.5 overflow-hidden rounded-full">
        <div
          className={cn('h-full rounded-full transition-all duration-500', barTone)}
          style={{ width: `${pct}%` }}
          role="progressbar"
          aria-valuenow={safeActive}
          aria-valuemin={0}
          aria-valuemax={safeMax}
          aria-label={`${label} utilization`}
        />
      </div>
    </div>
  )
}

/**
 * Seat and tenant quota meters from license utilization payload.
 * @param {{ utilization?: { users?: { active?: number, max?: number }, tenants?: { active?: number, max?: number }, proxy_sources?: { active?: number, max?: number, warnings?: string[] } } | null, maxUsers?: number, maxTenants?: number }} props
 */
export function UtilizationMeters({ utilization, maxUsers, maxTenants }) {
  const users = utilization?.users ?? { active: 0, max: maxUsers ?? 100 }
  const tenants = utilization?.tenants ?? { active: 1, max: maxTenants ?? 1 }
  const proxy = utilization?.proxy_sources
  const proxyUnavailable =
    Boolean(proxy?.unavailable) || proxy?.status === 'unavailable' || proxy?.active == null
  const proxyWarn = !proxyUnavailable && Array.isArray(proxy?.warnings) && proxy.warnings.length > 0

  return (
    <div className="grid gap-6 sm:grid-cols-2">
      <MeterBar label="Licensed users" active={users.active} max={users.max} />
      <MeterBar label="MSP tenants" active={tenants.active} max={tenants.max} tone="secondary" />
      {proxy && !proxyUnavailable ? (
        <div className="sm:col-span-2 space-y-1">
          <MeterBar
            label="Staff sources (30 days)"
            active={proxy.active}
            max={proxy.max}
            tone={proxyWarn ? 'secondary' : 'primary'}
          />
          {proxyWarn ? (
            <p className="text-amber-700 dark:text-amber-300 text-xs">
              Over pack seat count — browsing is not blocked.
            </p>
          ) : null}
        </div>
      ) : proxy ? (
        <p className="sm:col-span-2 text-muted-foreground text-sm" data-testid="proxy-sources-unavailable">
          Staff sources (30 days) unavailable — activity count could not be read.
        </p>
      ) : null}
    </div>
  )
}
