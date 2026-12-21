import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { CheckIcon, DownloadIcon, PencilIcon, PlusIcon, RotateCcwIcon } from 'lucide-react'
import { useMemo, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ConfirmActionDialog } from '@/components/ConfirmActionDialog.jsx'
import { FOCUS_RING, KpiTile, sourceLabel } from '@/components/KpiTile.jsx'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { cn } from '@/lib/utils'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { getCatalog, getLayout, layoutKeys, putLayout, resetLayout } from './layoutApi.js'
import {
  activeDashboard,
  addWidget,
  allowedSizes,
  moveWidget,
  refusalsFrom,
  removeWidget,
  resizeWidget,
  toPutBody,
} from './layoutModel.js'
import WidgetCatalog from './WidgetCatalog.jsx'
import WidgetShell from './WidgetShell.jsx'
import WidgetBody, { widgetTitle } from './widgets/WidgetBody.jsx'
import { WIDGET_READS } from './widgets/widgetData.js'
import { widgetById } from './registry.js'

const BTN = cn(
  'inline-flex h-8 items-center gap-1.5 rounded-md border px-3 text-sm font-medium disabled:cursor-not-allowed disabled:opacity-50',
  FOCUS_RING,
)
const BTN_SECONDARY = cn(BTN, 'border-seam-strong bg-panel text-ink hover:bg-panel-sunk')
const BTN_PRIMARY = cn(BTN, 'border-transparent bg-primary text-primary-foreground hover:bg-primary/90')

/** Source named on each widget: the registry's source (the read's real store). */
function widgetSource(id) {
  return WIDGET_READS[/** @type {keyof typeof WIDGET_READS} */ (id)]?.source || widgetById(id)?.source || ''
}

/**
 * "Your dashboard" (spec §3.2, §4, §5.2) over the W8C-2 layout store.
 *
 * - The layout, its source (mine / company / role) and the health strip come from the server, already
 *   filtered for this role, edition and licence; licence-needed and not-measured widgets are shown as
 *   such and never read data.
 * - Edit: add from the server catalog, remove (confirmed), resize (radiogroup) and reorder from the
 *   keyboard (Space, arrows, Space; Esc cancels), each step announced. Nothing is saved until Save.
 * - Save sends ids, sizes and order only; a 422 refusal keeps the draft and names what was refused.
 */
export default function DashboardPage() {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const layoutQ = useQuery({ queryKey: layoutKeys.layout(), queryFn: getLayout, retry: false })
  const [editing, setEditing] = useState(false)
  const [draft, setDraft] = useState(/** @type {any[] | null} */ (null))
  const [picked, setPicked] = useState(/** @type {{ id: string, from: number } | null} */ (null))
  const [announce, setAnnounce] = useState('')
  const [catalogOpen, setCatalogOpen] = useState(false)
  const [removing, setRemoving] = useState(/** @type {string | null} */ (null))
  const [resetOpen, setResetOpen] = useState(false)
  const [saveError, setSaveError] = useState('')
  const [notice, setNotice] = useState('')
  const editButton = useRef(/** @type {HTMLButtonElement | null} */ (null))

  const catalogQ = useQuery({
    queryKey: layoutKeys.catalog(),
    queryFn: getCatalog,
    enabled: editing && catalogOpen,
    retry: false,
  })

  const layout = layoutQ.data
  const dash = activeDashboard(layout)
  const saved = useMemo(() => [...(dash.widgets || [])].sort((a, b) => (a.order ?? 0) - (b.order ?? 0)), [dash])
  const widgets = editing && draft ? draft : saved
  const max = Number(layout?.limits?.max_widgets_per_dashboard) || 24

  const save = useMutation({
    mutationFn: () => putLayout(toPutBody(layout, draft || saved)),
    onSuccess: (data) => {
      qc.setQueryData(layoutKeys.layout(), data)
      setEditing(false)
      setDraft(null)
      setSaveError('')
      setNotice(t('console.dash.saved'))
      editButton.current?.focus?.()
    },
    onError: (err) => {
      const refused = refusalsFrom(err)
      if (refused) {
        const list = refused
          .map((r) => t('console.dash.refusedItem', { title: widgetTitle(r.id, t), reason: t(`console.dash.refusedReason.${r.reason}`, { defaultValue: r.reason }) }))
          .join(', ')
        setSaveError(t('console.dash.refused', { list }))
      } else {
        setSaveError(t('console.dash.saveError', { message: formatApiError(err) }))
      }
    },
  })

  const reset = useMutation({
    mutationFn: resetLayout,
    onSuccess: (data) => {
      qc.setQueryData(layoutKeys.layout(), data)
      setResetOpen(false)
      setEditing(false)
      setDraft(null)
    },
    onError: (err) => setSaveError(t('console.dash.saveError', { message: formatApiError(err) })),
  })

  const startEdit = () => {
    setDraft(saved.map((w) => ({ ...w })))
    setEditing(true)
    setSaveError('')
    setNotice('')
  }
  const cancelEdit = () => {
    setEditing(false)
    setDraft(null)
    setPicked(null)
    setSaveError('')
  }

  const downloadLayout = () => {
    const blob = new Blob([JSON.stringify(toPutBody(layout, saved), null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = 'amastan-dashboard-layout.json'
    a.click()
    URL.revokeObjectURL(url)
  }

  /** @param {any} w @param {number} index */
  const editingFor = (w, index) => {
    if (!editing) return null
    const title = widgetTitle(w.id, t)
    const total = widgets.length
    return {
      picked: picked?.id === w.id,
      position: index + 1,
      total,
      sizes: allowedSizes(w.id),
      onPickUp: () => {
        setPicked({ id: w.id, from: index })
        setAnnounce(t('console.dash.pickedUp', { title }))
      },
      onMove: (delta) => {
        const next = moveWidget(widgets, index, delta)
        if (next === widgets) return
        setDraft(next)
        setAnnounce(t('console.dash.moved', { title, position: index + delta + 1, total }))
      },
      onDrop: () => {
        setPicked(null)
        setAnnounce(t('console.dash.dropped', { title, position: index + 1, total }))
      },
      onCancel: () => {
        if (!picked) return
        const back = moveWidget(widgets, index, picked.from - index)
        setDraft(back)
        setPicked(null)
        setAnnounce(t('console.dash.cancelled', { title, position: picked.from + 1 }))
      },
      onResize: (size) => setDraft(resizeWidget(widgets, w.id, size)),
      onRemove: () => setRemoving(w.id),
    }
  }

  const source = layout?.source
  return (
    <div className="mx-auto max-w-[1200px] space-y-4 p-4 md:p-6">
      <div className="flex flex-wrap items-start gap-3">
        <div className="min-w-0 flex-1">
          <h1 className="m-0 text-2xl font-semibold text-ink">{t('console.dash.title')}</h1>
          <p className="m-0 mt-1 text-sm text-ink-slate">{editing ? t('console.dash.editingHint') : t('console.dash.subtitle')}</p>
          {source ? (
            <p className="m-0 mt-1 text-xs text-ink-faint">
              {t(`console.dash.source.${source}`, { defaultValue: '' })} ·{' '}
              {t('console.dash.count', { count: widgets.length, max })}
            </p>
          ) : null}
        </div>
        {layout ? (
          <div className="flex flex-wrap items-center gap-2">
            {editing ? (
              <>
                <button type="button" className={BTN_SECONDARY} onClick={() => setResetOpen(true)}>
                  <RotateCcwIcon className="size-4" aria-hidden />
                  {t('console.dash.reset')}
                </button>
                <button
                  type="button"
                  className={BTN_SECONDARY}
                  onClick={() => setCatalogOpen(true)}
                  disabled={widgets.length >= max}
                >
                  <PlusIcon className="size-4" aria-hidden />
                  {t('console.dash.addWidget')}
                </button>
                <button type="button" className={BTN_SECONDARY} onClick={cancelEdit} disabled={save.isPending}>
                  {t('console.dash.cancel')}
                </button>
                <button type="button" className={BTN_PRIMARY} onClick={() => save.mutate()} disabled={save.isPending}>
                  <CheckIcon className="size-4" aria-hidden />
                  {t('console.dash.save')}
                </button>
              </>
            ) : (
              <button ref={editButton} type="button" className={BTN_SECONDARY} onClick={startEdit}>
                <PencilIcon className="size-4" aria-hidden />
                {t('console.dash.edit')}
              </button>
            )}
          </div>
        ) : null}
      </div>

      <p aria-live="polite" className="sr-only">
        {announce}
      </p>
      {notice ? (
        <p role="status" className="m-0 text-sm text-ink-slate">
          {notice}
        </p>
      ) : null}
      {saveError ? (
        <p role="alert" className="m-0 rounded-md bg-block-wash p-3 text-sm text-ink">
          {saveError}
        </p>
      ) : null}

      {layoutQ.isPending ? <KpiTile label={t('console.dash.title')} state="loading" /> : null}
      {layoutQ.isError ? (
        <KpiTile
          label={t('console.dash.title')}
          state="error"
          errorText={t('console.dash.loadError')}
          onRetry={() => layoutQ.refetch()}
        />
      ) : null}

      {layout && !widgets.length ? (
        <div className="rounded-lg border border-dashed border-ink-faint p-6 text-sm text-ink-slate">
          <p className="m-0">{t('console.dash.empty')}</p>
          {!editing ? (
            <button type="button" className={cn(BTN_SECONDARY, 'mt-3')} onClick={startEdit}>
              <PlusIcon className="size-4" aria-hidden />
              {t('console.dash.addWidget')}
            </button>
          ) : null}
        </div>
      ) : null}

      {layout && widgets.length ? (
        <div className="grid grid-cols-12 gap-4">
          {widgets.map((w, i) => {
            const def = widgetById(w.id)
            const src = widgetSource(w.id)
            const dashed = w.state === 'not-measured' || w.state === 'licence-needed'
            return (
              <WidgetShell
                key={w.id}
                widgetId={w.id}
                size={w.size}
                title={widgetTitle(w.id, t)}
                href={def?.href}
                meta={!dashed && src ? sourceLabel(src, t) : null}
                dashed={dashed}
                editing={editingFor(w, i)}
              >
                <WidgetBody widget={w} healthStrip={layout.health_strip || []} />
              </WidgetShell>
            )
          })}
        </div>
      ) : null}

      <WidgetCatalog
        open={catalogOpen}
        onOpenChange={setCatalogOpen}
        catalog={catalogQ.data}
        isLoading={catalogQ.isPending && catalogOpen}
        isError={catalogQ.isError}
        addedIds={new Set(widgets.map((w) => w.id))}
        full={widgets.length >= max}
        max={max}
        onAdd={(entry) => {
          const next = addWidget(widgets, entry, max)
          if (next !== widgets) setDraft(next)
        }}
      />

      <ConfirmActionDialog
        open={Boolean(removing)}
        onOpenChange={(o) => !o && setRemoving(null)}
        title={t('console.dash.removeTitle', { title: removing ? widgetTitle(removing, t) : '' })}
        description={t('console.dash.removeBody')}
        confirmLabel={t('console.dash.removeConfirm')}
        cancelLabel={t('console.dash.cancel')}
        variant="default"
        onConfirm={() => {
          if (removing) setDraft(removeWidget(widgets, removing))
          setRemoving(null)
        }}
      />

      <Dialog open={resetOpen} onOpenChange={setResetOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('console.dash.resetTitle')}</DialogTitle>
            <DialogDescription>{t('console.dash.resetBody')}</DialogDescription>
          </DialogHeader>
          <button type="button" className={BTN_SECONDARY} onClick={downloadLayout}>
            <DownloadIcon className="size-4" aria-hidden />
            {t('console.dash.download')}
          </button>
          <DialogFooter>
            <button type="button" className={BTN_SECONDARY} onClick={() => setResetOpen(false)} disabled={reset.isPending}>
              {t('console.dash.cancel')}
            </button>
            <button type="button" className={BTN_SECONDARY} onClick={() => reset.mutate()} disabled={reset.isPending}>
              <RotateCcwIcon className="size-4 text-block" aria-hidden />
              {t('console.dash.resetConfirm')}
            </button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}
