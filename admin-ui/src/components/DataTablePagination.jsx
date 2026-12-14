import { useTranslation } from 'react-i18next'
import { Button } from '@/components/ui/button'
import { cn } from '@/lib/utils'

export const PAGE_SIZES = [20, 50, 100, 500]

/**
 * Shared table footer: page size select, range label, and prev/next controls.
 */
export function DataTablePagination({
  page,
  pageSize,
  total,
  onPageChange,
  onPageSizeChange,
  disabled = false,
  className,
}) {
  const { t } = useTranslation()
  const totalPages = Math.max(1, Math.ceil(total / pageSize))
  const start = total === 0 ? 0 : (page - 1) * pageSize + 1
  const end = Math.min(page * pageSize, total)

  return (
    <div
      className={cn(
        'text-muted-foreground flex flex-col gap-3 text-sm sm:flex-row sm:flex-wrap sm:items-center sm:justify-between',
        className,
      )}
    >
      <div className="flex flex-wrap items-center gap-2">
        <span className="whitespace-nowrap">{t('pagination.rowsPerPage')}</span>
        <select
          className={cn(
            'border-input bg-background h-9 rounded-md border px-2 text-foreground text-sm shadow-xs',
          )}
          value={pageSize}
          aria-label={t('pagination.rowsPerPage')}
          disabled={disabled}
          onChange={(e) => onPageSizeChange(Number(e.target.value))}
        >
          {PAGE_SIZES.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <span>
          {total === 0
            ? t('pagination.zeroEntries')
            : t('pagination.showing', { start, end, total })}
        </span>
        <div className="flex items-center gap-1">
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={disabled || page <= 1}
            onClick={() => onPageChange(Math.max(1, page - 1))}
          >
            {t('common.previous')}
          </Button>
          <span className="text-muted-foreground px-1">
            {t('pagination.pageOf', { page, total: totalPages })}
          </span>
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={disabled || page >= totalPages}
            onClick={() => onPageChange(Math.min(totalPages, page + 1))}
          >
            {t('common.next')}
          </Button>
        </div>
      </div>
    </div>
  )
}
