import { cn } from '@/lib/utils'

/**
 * Page title on the slate plane. Actions sit on the inline end.
 * @param {{ title: string, subtitle?: string, children?: import('react').ReactNode, className?: string }} props
 */
export function PageHeader({ title, subtitle, children, className }) {
  return (
    <header className={cn('mb-2', className)}>
      <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
        <div>
          <h1 className="text-[1.625rem] leading-tight font-semibold tracking-[-0.025em] text-foreground">{title}</h1>
          {subtitle ? (
            <p className="mt-1.5 max-w-[680px] text-sm leading-relaxed text-muted-foreground">{subtitle}</p>
          ) : null}
        </div>
        {children ? <div className="flex shrink-0 flex-wrap items-center gap-2">{children}</div> : null}
      </div>
      <div className="mt-4 h-px bg-border" />
    </header>
  )
}
