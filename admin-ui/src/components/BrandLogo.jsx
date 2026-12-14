import { cn } from '@/lib/utils'

/**
 * Amastan brand mark (shield logo).
 * @param {{ className?: string, size?: number, alt?: string }} props
 */
export function BrandMark({ className, size = 40, alt = 'Amastan' }) {
  return (
    <img
      src="/amastan-shield.png"
      alt={alt}
      width={size}
      height={size}
      className={cn('shrink-0 rounded-lg object-contain', className)}
      draggable={false}
    />
  )
}
