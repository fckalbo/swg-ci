import { Outlet } from 'react-router-dom'
import { Skeleton } from '@/components/ui/skeleton'
import { useEdition } from '@/app/EditionContext.jsx'
import ModuleOffPage from '@/features/edition/ModuleOffPage.jsx'
import NotInEditionPage from '@/features/edition/NotInEditionPage.jsx'

/**
 * Route guard for a module page. When the edition does not have the module the route shows
 * "Not included in this edition" (not the page, not a 404). When the edition can have it but it
 * is off, the route shows how to turn it on. Until the edition answer arrives
 * (or the short wait ends) it shows a skeleton so a hidden page never flashes.
 * @param {{ module: string }} props
 */
export function RequireModule({ module }) {
  const { ready, moduleState, isModuleOn } = useEdition()
  if (!ready) {
    return (
      <div className="p-6" aria-busy="true">
        <Skeleton className="mb-4 h-8 w-48" />
        <Skeleton className="h-64 w-full" />
      </div>
    )
  }
  const state = moduleState ? moduleState(module) : isModuleOn(module) ? 'on' : 'absent'
  if (state === 'off') return <ModuleOffPage module={module} />
  if (state === 'absent') return <NotInEditionPage />
  return <Outlet />
}
