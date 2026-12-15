import { useEffect, useRef, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { ListChecksIcon } from 'lucide-react'
import { LongTask } from '@/shared/ui/LongTask.jsx'
import { listTasks } from './api.js'

/** Top-bar Tasks button + panel (§4.1). */
export default function TasksButton() {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const [open, setOpen] = useState(false)
  const panelRef = useRef(null)
  const q = useQuery({
    queryKey: ['tasks', 'panel'],
    queryFn: () => listTasks({ since: '24h' }),
    staleTime: 10_000,
    refetchInterval: 15_000,
  })
  const items = q.data?.items || []
  const active = items.filter((x) => x.state === 'running' || x.state === 'waiting')
  const failedRecent = items.filter((x) => x.state === 'failed')
  const badge = active.length
  const label = t('tasks.bellLabel', {
    running: active.length,
    failed: failedRecent.length,
  })

  useEffect(() => {
    if (!open) return undefined
    function onKey(e) {
      if (e.key === 'Escape') setOpen(false)
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [open])

  const panelRows = [
    ...active,
    ...items.filter((x) => x.state === 'failed' || x.state === 'done').slice(0, 5),
  ].slice(0, 5)

  return (
    <div className="relative">
      <button
        type="button"
        className="relative rounded-md p-1.5 text-ink-slate hover:bg-panel-sunk hover:text-ink focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-petrol"
        aria-label={label}
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
      >
        <ListChecksIcon className="size-5" aria-hidden />
        {badge > 0 ? (
          <span className="absolute -top-1 end-0 min-w-4 rounded-full bg-petrol px-1 text-center text-[10px] leading-4 font-semibold text-[var(--on-fill)]">
            {badge > 99 ? '99+' : badge}
          </span>
        ) : null}
        {failedRecent.length > 0 ? (
          <span
            className="absolute -bottom-0.5 -end-0.5 flex size-3.5 items-center justify-center rounded-full bg-[var(--verdict-block)] text-[9px] font-bold text-white"
            aria-hidden
          >
            !
          </span>
        ) : null}
      </button>
      {open ? (
        <>
          <button type="button" className="fixed inset-0 z-40 cursor-default" aria-label={t('ksar.close')} onClick={() => setOpen(false)} />
          <div
            ref={panelRef}
            role="dialog"
            aria-label={t('tasks.title')}
            className="absolute end-0 z-50 mt-2 w-[400px] rounded-lg border border-seam bg-panel shadow-[var(--shadow-dialog)]"
          >
            <div className="border-b border-seam px-3 py-2 text-sm font-semibold">{t('tasks.title')}</div>
            <div className="max-h-80 space-y-1 overflow-y-auto p-2">
              {panelRows.length === 0 ? (
                <p className="px-2 py-4 text-sm text-ink-slate">{t('tasks.panelEmpty')}</p>
              ) : (
                panelRows.map((task) => (
                  <button
                    key={task.id}
                    type="button"
                    className="block w-full rounded-md px-1 py-1 text-start hover:bg-panel-sunk"
                    onClick={() => {
                      setOpen(false)
                      navigate(`/tasks/${task.id}`)
                    }}
                  >
                    <LongTask task={task} size="row" />
                  </button>
                ))
              )}
            </div>
            <div className="border-t border-seam px-3 py-2">
              <Link
                to="/tasks"
                className="text-sm text-petrol hover:underline"
                onClick={() => setOpen(false)}
              >
                {t('tasks.openAll')}
              </Link>
            </div>
          </div>
        </>
      ) : null}
    </div>
  )
}
