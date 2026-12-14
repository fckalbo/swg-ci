export function EmptyState({ icon: Icon, title, subtitle, action, className = '' }) {
  return (
    <div
      className={`flex flex-col items-center justify-center gap-2 rounded-lg border border-dashed border-border bg-muted/30 py-12 text-center ${className}`}
    >
      {Icon ? <Icon className="text-muted-foreground size-10 stroke-[1.25]" aria-hidden /> : null}
      <h3 className="font-heading text-base font-medium">{title}</h3>
      {subtitle ? <p className="text-muted-foreground max-w-sm text-sm">{subtitle}</p> : null}
      {action ? <div className="mt-2">{action}</div> : null}
    </div>
  )
}
