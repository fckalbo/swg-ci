import { cn } from '@/lib/utils'

/**
 * @param {{
 *   label: string,
 *   name: string,
 *   options: { value: string, title: string, description?: string }[],
 *   value: string,
 *   onChange: (value: string) => void,
 * }} props
 */
export function RadioCard({ label, name, options, value, onChange }) {
  return (
    <div role="radiogroup" aria-label={label} className="flex flex-col gap-2">
      {options.map((option) => {
        const selected = option.value === value
        const inputId = `${name}-${option.value}`
        return (
          <label
            key={option.value}
            htmlFor={inputId}
            data-selected={selected ? 'true' : 'false'}
            className={cn(
              'flex cursor-pointer gap-3 rounded-lg px-3 py-3 focus-within:outline focus-within:outline-2 focus-within:outline-offset-2 focus-within:outline-petrol',
              selected ? 'border-2 border-petrol bg-petrol-wash' : 'border border-seam-strong bg-panel',
            )}
          >
            <input
              id={inputId}
              type="radio"
              name={name}
              value={option.value}
              checked={selected}
              onChange={() => onChange(option.value)}
              className="mt-1 accent-[var(--petrol-fill)]"
            />
            <span>
              <span className="block text-sm font-semibold text-ink">{option.title}</span>
              {option.description ? <span className="mt-0.5 block text-[0.8125rem] text-ink-slate">{option.description}</span> : null}
            </span>
          </label>
        )
      })}
    </div>
  )
}
