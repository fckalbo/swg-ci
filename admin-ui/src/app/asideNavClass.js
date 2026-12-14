import { cn } from '@/lib/utils'

/**
 * Rail classes for AppLayout. Closed mobile slides off on the inline-start side;
 * md+ never translates, so RTL cannot push the menu past the viewport (F-089).
 *
 * @param {boolean} mobileNavOpen
 * @param {string} [className]
 */
export function asideNavClass(mobileNavOpen, className) {
  return cn(
    'fixed inset-y-0 start-0 z-50 flex w-[248px] shrink-0 flex-col border-e border-rail-seam bg-ground md:static md:translate-x-0',
    mobileNavOpen
      ? 'translate-x-0'
      : 'max-md:ltr:-translate-x-full max-md:rtl:translate-x-full',
    className,
  )
}
