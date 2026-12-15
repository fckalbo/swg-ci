import { Link } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { cn } from '@/lib/utils'

/**
 * @param {{
 *   tileId: string,
 *   href: string,
 *   value: string | null,
 *   loading?: boolean,
 *   error?: boolean,
 *   notMeasured?: boolean,
 *   wallboard?: boolean,
 * }} props
 */
export function RoleTile({ tileId, href, value, loading, error, notMeasured, wallboard }) {
  const { t } = useTranslation('views')
  const title = t(`tiles.${tileId}.title`, { defaultValue: tileId })
  const detail = notMeasured
    ? t('tile.notMeasured')
    : error
      ? t('tile.loadError')
      : loading
        ? t('tile.loading')
        : value ?? t('tile.notMeasured')

  return (
    <Link
      to={href}
      data-testid={`role-tile-${tileId}`}
      data-not-measured={notMeasured ? '1' : undefined}
      className={cn(
        'block rounded-lg border border-seam bg-panel p-4 text-ink no-underline transition-colors hover:border-petrol focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-petrol',
        wallboard && 'p-6',
      )}
    >
      <div className={cn('text-ink-slate', wallboard ? 'text-base' : 'text-sm')}>{title}</div>
      <div
        className={cn(
          'mt-2 font-semibold text-ink',
          wallboard ? 'text-3xl leading-tight tracking-tight' : 'text-xl',
          (notMeasured || (!loading && !error && value == null)) && 'font-normal text-ink-slate',
        )}
      >
        {detail}
      </div>
      <div className={cn('mt-2 text-ink-slate', wallboard ? 'text-sm' : 'text-xs')}>{t('tile.openDetail')}</div>
    </Link>
  )
}
