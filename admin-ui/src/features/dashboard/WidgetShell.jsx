import { ArrowRightIcon, GripVerticalIcon, XIcon } from 'lucide-react'
import { useId, useRef } from 'react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { FOCUS_RING } from '@/components/KpiTile.jsx'
import { cn } from '@/lib/utils'
import { gridSpanClass } from './layoutModel.js'

const SIZES = /** @type {const} */ (['S', 'M', 'L'])

function isRtl() {
  return typeof document !== 'undefined' && document.documentElement.getAttribute('dir') === 'rtl'
}

/**
 * One dashboard widget frame (spec §3.2, §6 amendment).
 *
 * Edit mode: a Move handle (Space picks up, arrows move, Space drops, Esc cancels; left / right follow
 * the reading direction), an S/M/L radiogroup limited to the sizes the widget allows, and Remove
 * (the page confirms). Drag and drop is not required: every move works from the keyboard.
 *
 * @param {{
 *   widgetId: string,
 *   size: 'S' | 'M' | 'L',
 *   title: string,
 *   meta?: import('react').ReactNode,
 *   href?: string,
 *   dashed?: boolean,
 *   editing?: {
 *     picked: boolean, position: number, total: number, sizes: string[],
 *     onPickUp: () => void, onMove: (delta: number) => void, onDrop: () => void, onCancel: () => void,
 *     onResize: (size: string) => void, onRemove: () => void,
 *   } | null,
 *   children?: import('react').ReactNode,
 * }} props
 */
export default function WidgetShell({ widgetId, size, title, meta, href, dashed = false, editing = null, children }) {
  const { t } = useTranslation()
  const headingId = useId()
  const radios = useRef(/** @type {(HTMLButtonElement | null)[]} */ ([]))

  /** @param {import('react').KeyboardEvent} e */
  const onHandleKey = (e) => {
    if (!editing) return
    if (e.key === ' ' || e.key === 'Enter') {
      e.preventDefault()
      if (editing.picked) editing.onDrop()
      else editing.onPickUp()
      return
    }
    if (!editing.picked) return
    const rtl = isRtl()
    /** @type {Record<string, number>} */
    const deltas = {
      ArrowUp: -1,
      ArrowDown: 1,
      ArrowLeft: rtl ? 1 : -1,
      ArrowRight: rtl ? -1 : 1,
    }
    if (e.key in deltas) {
      e.preventDefault()
      editing.onMove(deltas[e.key])
    } else if (e.key === 'Escape') {
      e.preventDefault()
      editing.onCancel()
    }
  }

  const sizes = editing ? SIZES.filter((s) => editing.sizes.includes(s)) : []
  /** @param {import('react').KeyboardEvent} e @param {number} i */
  const onRadioKey = (e, i) => {
    const rtl = isRtl()
    const next = { ArrowRight: rtl ? -1 : 1, ArrowDown: 1, ArrowLeft: rtl ? 1 : -1, ArrowUp: -1 }[e.key]
    if (next == null || !editing) return
    e.preventDefault()
    const j = (i + next + sizes.length) % sizes.length
    editing.onResize(sizes[j])
    radios.current[j]?.focus()
  }

  return (
    <section
      data-widget-id={widgetId}
      aria-labelledby={headingId}
      className={cn(
        gridSpanClass(size),
        'flex min-w-0 flex-col rounded-lg border bg-panel text-ink',
        dashed ? 'border-dashed border-ink-faint bg-panel-sunk' : 'border-seam',
        editing && 'outline-2 outline-dashed outline-offset-2 outline-ring',
        editing?.picked && 'bg-petrol-wash shadow-lg',
      )}
    >
      {editing ? (
        <div className="flex items-center gap-2 border-b border-seam px-3 py-1.5">
          <button
            type="button"
            aria-label={t('console.dash.move', { title })}
            aria-pressed={editing.picked}
            aria-describedby={`${headingId}-pos`}
            onKeyDown={onHandleKey}
            onClick={(e) => {
              // Keyboard activation is handled in onKeyDown (detail 0); this is the pointer path.
              if (e.detail === 0) return
              if (editing.picked) editing.onDrop()
              else editing.onPickUp()
            }}
            className={cn('inline-flex h-7 items-center gap-1 rounded-md px-1.5 text-xs text-ink-slate hover:bg-panel-sunk', FOCUS_RING)}
          >
            <GripVerticalIcon className="size-4" aria-hidden />
            {t('console.dash.moveLabel')}
          </button>
          <span id={`${headingId}-pos`} className="sr-only">
            {t('console.bell.detail.position', { index: editing.position, total: editing.total })}
          </span>
          <div role="radiogroup" aria-label={t('console.dash.size', { title })} className="ms-auto flex gap-0.5">
            {sizes.map((s, i) => (
              <button
                key={s}
                ref={(el) => {
                  radios.current[i] = el
                }}
                type="button"
                role="radio"
                aria-checked={size === s}
                // WCAG 2.5.3: the name keeps the visible letter ("Small (S)", "صغير (S)").
                aria-label={`${t(`console.dash.sizeName.${s}`)} (${s})`}
                tabIndex={size === s ? 0 : -1}
                onKeyDown={(e) => onRadioKey(e, i)}
                onClick={() => editing.onResize(s)}
                className={cn(
                  'inline-flex h-6 min-w-6 items-center justify-center rounded-sm border px-1 text-xs font-medium',
                  size === s ? 'border-[var(--chip-selected-edge)] bg-[var(--chip-selected-bg)] text-[var(--chip-selected-fg)]' : 'border-transparent text-ink-slate hover:bg-panel-sunk',
                  FOCUS_RING,
                )}
              >
                {s}
              </button>
            ))}
          </div>
          <button
            type="button"
            aria-label={t('console.dash.remove', { title })}
            onClick={editing.onRemove}
            className={cn('inline-flex size-7 items-center justify-center rounded-md text-ink-slate hover:bg-panel-sunk', FOCUS_RING)}
          >
            <XIcon className="size-4 text-block" aria-hidden />
          </button>
        </div>
      ) : null}
      <div className={cn('flex flex-1 flex-col p-4', editing && 'opacity-45')}>
        <div className="mb-2 flex items-start gap-2">
          <h2 id={headingId} className="m-0 min-w-0 flex-1 text-sm font-semibold text-ink">
            {title}
          </h2>
          {href && !editing ? (
            <Link
              to={href}
              aria-label={t('console.dash.openNamed', { title })}
              className={cn('inline-flex shrink-0 items-center gap-1 rounded-sm text-xs font-medium text-petrol hover:underline', FOCUS_RING)}
            >
              {t('console.dash.open')}
              <ArrowRightIcon className="size-3.5 rtl:rotate-180" aria-hidden />
            </Link>
          ) : null}
        </div>
        <div className="min-w-0 flex-1">{children}</div>
        {meta ? (
          <p data-widget-meta className="mt-3 text-[0.7rem] text-ink-faint">
            {meta}
          </p>
        ) : null}
      </div>
    </section>
  )
}
