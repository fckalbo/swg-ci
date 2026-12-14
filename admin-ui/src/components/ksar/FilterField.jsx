import { SearchIcon } from 'lucide-react'
import { cn } from '@/lib/utils'

/**
 * Search field used in a table toolbar.
 * @param {{ label: string, className?: string } & import('react').InputHTMLAttributes<HTMLInputElement>} props
 */
export function FilterField({ label, className, id, placeholder, ...props }) {
  const fieldId = id || 'ksar-filter-field'
  return (
    <div className={cn('relative min-w-[12rem]', className)}>
      <label htmlFor={fieldId} className="sr-only">
        {label}
      </label>
      <SearchIcon className="pointer-events-none absolute start-3 top-1/2 size-4 -translate-y-1/2 text-ink-faint" aria-hidden />
      <input
        id={fieldId}
        type="search"
        placeholder={placeholder || label}
        className="w-full rounded-md border border-seam-strong bg-panel py-[9px] pe-3 ps-9 text-sm text-ink placeholder:text-ink-faint focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-petrol"
        {...props}
      />
    </div>
  )
}
