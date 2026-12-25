import { CheckIcon, CircleDashedIcon, PlusIcon } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { FOCUS_RING, sourceLabel } from '@/components/KpiTile.jsx'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { cn } from '@/lib/utils'
import { widgetKey, widgetTitle } from './widgets/WidgetBody.jsx'

/**
 * One catalog card (spec §3.13): available → Add; already on the dashboard → "Added" (a selection,
 * petrol, not a green verdict); licence-needed → no Add, with the reason. Static text only, no data.
 *
 * @param {{ entry: any, added: boolean, full: boolean, onAdd: () => void }} props
 */
export function CatalogCard({ entry, added, full, onAdd }) {
  const { t } = useTranslation()
  const title = widgetTitle(entry.id, t)
  return (
    <li data-catalog-id={entry.id} className="flex items-start gap-3 rounded-md border border-seam bg-panel p-3">
      <div className="min-w-0 flex-1">
        <p className="m-0 text-sm font-semibold text-ink">{title}</p>
        <p className="m-0 mt-0.5 text-xs text-ink-slate">{t(`console.widget.${widgetKey(entry.id)}.desc`, { defaultValue: '' })}</p>
        <p className="m-0 mt-1 text-[0.7rem] text-ink-faint">
          {sourceLabel(entry.source, t)} · {t('console.dash.sizesLine', { sizes: (entry.sizes || []).join(' / ') })}
        </p>
      </div>
      {entry.licence_needed ? (
        <span className="inline-flex shrink-0 items-center gap-1 rounded-sm border border-dashed border-not-measured-stroke px-2 py-1 text-xs text-ink-slate">
          <CircleDashedIcon className="size-3.5" aria-hidden />
          {t('console.dash.licenceNeeded')}
        </span>
      ) : added ? (
        <span className="inline-flex shrink-0 items-center gap-1 rounded-sm border border-[var(--chip-selected-edge)] bg-[var(--chip-selected-bg)] px-2 py-1 text-xs font-medium text-[var(--chip-selected-fg)]">
          <CheckIcon className="size-3.5" aria-hidden />
          {t('console.dash.added')}
        </span>
      ) : (
        <button
          type="button"
          disabled={full}
          onClick={onAdd}
          aria-label={t('console.dash.addNamed', { title })}
          className={cn(
            'inline-flex h-8 shrink-0 items-center gap-1 rounded-md border border-seam-strong bg-panel px-3 text-sm font-medium text-ink hover:bg-panel-sunk disabled:opacity-50',
            FOCUS_RING,
          )}
        >
          <PlusIcon className="size-4" aria-hidden />
          {t('console.dash.add')}
        </button>
      )}
    </li>
  )
}

/**
 * The catalog: only what `GET /api/user/dashboard/catalog` returned for this person (the client never
 * decides role visibility), grouped in the server's group order.
 *
 * @param {{
 *   open: boolean,
 *   onOpenChange: (open: boolean) => void,
 *   catalog: { groups?: string[], widgets?: any[] } | undefined,
 *   isLoading: boolean,
 *   isError: boolean,
 *   addedIds: Set<string>,
 *   full: boolean,
 *   max: number,
 *   onAdd: (entry: any) => void,
 * }} props
 */
export default function WidgetCatalog({ open, onOpenChange, catalog, isLoading, isError, addedIds, full, max, onAdd }) {
  const { t } = useTranslation()
  const widgets = Array.isArray(catalog?.widgets) ? catalog.widgets : []
  const groups = Array.isArray(catalog?.groups) && catalog.groups.length ? catalog.groups : [...new Set(widgets.map((w) => w.group))]
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[85vh] overflow-y-auto sm:max-w-xl">
        <div data-widget-catalog className="space-y-4">
          <DialogHeader>
            <DialogTitle>{t('console.dash.catalogTitle')}</DialogTitle>
            <DialogDescription>{t('console.dash.catalogHint')}</DialogDescription>
          </DialogHeader>
          {isLoading ? <p className="text-sm text-ink-slate">{t('console.kpi.loading')}</p> : null}
          {isError ? (
            <p role="alert" className="text-sm text-block">
              {t('console.kpi.couldNotLoad')}
            </p>
          ) : null}
          {full ? <p className="text-sm text-ink-slate">{t('console.dash.full', { max })}</p> : null}
          {groups.map((g) => {
            const list = widgets.filter((w) => w.group === g)
            if (!list.length) return null
            return (
              <section key={g} aria-labelledby={`cat-${g}`}>
                <h3 id={`cat-${g}`} className="m-0 mb-2 text-xs font-semibold text-ink-slate">
                  {t(`console.dash.group.${g}`, { defaultValue: g })}
                </h3>
                <ul className="m-0 list-none space-y-2 p-0">
                  {list.map((entry) => (
                    <CatalogCard
                      key={entry.id}
                      entry={entry}
                      added={addedIds.has(entry.id)}
                      full={full}
                      onAdd={() => onAdd(entry)}
                    />
                  ))}
                </ul>
              </section>
            )
          })}
        </div>
      </DialogContent>
    </Dialog>
  )
}
