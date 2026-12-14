import { useRef } from 'react'
import { cn } from '@/lib/utils'

/**
 * @param {{
 *   label: string,
 *   tabs: { id: string, label: string, panel?: import('react').ReactNode }[],
 *   value: string,
 *   onChange: (id: string) => void,
 * }} props
 */
export function Tabs({ label, tabs, value, onChange }) {
  const listRef = useRef(null)

  function onKeyDown(event) {
    const current = tabs.findIndex((tab) => tab.id === value)
    if (current < 0) return
    const horizontal = event.key === 'ArrowRight' || event.key === 'ArrowLeft'
    if (!horizontal && event.key !== 'Home' && event.key !== 'End') return
    event.preventDefault()
    const dir = typeof document !== 'undefined' && document.documentElement.dir === 'rtl' ? -1 : 1
    let next = current
    if (event.key === 'Home') next = 0
    else if (event.key === 'End') next = tabs.length - 1
    else if (event.key === 'ArrowRight') next = (current + dir + tabs.length) % tabs.length
    else if (event.key === 'ArrowLeft') next = (current - dir + tabs.length) % tabs.length
    const tab = tabs[next]
    onChange(tab.id)
    const buttons = listRef.current?.querySelectorAll('[role="tab"]')
    buttons?.[next]?.focus()
  }

  return (
    <div>
      <div ref={listRef} role="tablist" aria-label={label} className="flex gap-1 border-b border-seam" onKeyDown={onKeyDown}>
        {tabs.map((tab) => {
          const selected = tab.id === value
          return (
            <button
              key={tab.id}
              type="button"
              role="tab"
              id={`ksar-tab-${tab.id}`}
              aria-selected={selected}
              aria-controls={tab.panel != null ? `ksar-panel-${tab.id}` : undefined}
              tabIndex={selected ? 0 : -1}
              className={cn(
                '-mb-px border-b-2 px-3 py-2 text-sm focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-petrol',
                selected ? 'border-petrol font-semibold text-petrol' : 'border-transparent text-ink-slate hover:text-ink',
              )}
              onClick={() => onChange(tab.id)}
            >
              {tab.label}
            </button>
          )
        })}
      </div>
      {tabs.map((tab) =>
        tab.panel == null ? null : (
          <div
            key={tab.id}
            role="tabpanel"
            id={`ksar-panel-${tab.id}`}
            aria-labelledby={`ksar-tab-${tab.id}`}
            hidden={tab.id !== value}
            className="pt-4"
          >
            {tab.panel}
          </div>
        ),
      )}
    </div>
  )
}
