import { cn } from '@/lib/utils'

/**
 * Hostnames, IPs, paths and codes. Always left-to-right, even in Arabic.
 * @param {{ children: import('react').ReactNode, className?: string }} props
 */
export function MonoText({ children, className }) {
  return (
    <span dir="ltr" className={cn('inline-block font-mono text-[0.8125rem] text-ink', className)}>
      {children}
    </span>
  )
}
