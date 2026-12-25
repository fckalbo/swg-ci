import { cn } from '@/lib/utils'

/**
 * @param {{
 *   label: string,
 *   options: { value: string, label: string }[],
 *   value: string,
 *   onChange: (value: string) => void,
 * }} props
 */
export function Segmented({ label, options, value, onChange }) {
  return (
    <div role="radiogroup" aria-label={label} className="inline-flex rounded-md bg-panel-sunk p-0.5">
      {options.map((option) => {
        const selected = option.value === value
        return (
          <button
            key={option.value}
            type="button"
            role="radio"
            aria-checked={selected}
            className={cn(
              'min-h-8 rounded-[5px] border px-3 text-sm focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-petrol',
              selected
                ? 'border-[var(--chip-selected-edge)] bg-[var(--chip-selected-bg)] font-semibold text-[var(--chip-selected-fg)]'
                : 'border-transparent text-ink-slate',
            )}
            onClick={() => onChange(option.value)}
          >
            {option.label}
          </button>
        )
      })}
    </div>
  )
}
