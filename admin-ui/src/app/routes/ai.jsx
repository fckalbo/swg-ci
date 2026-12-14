import { Route } from 'react-router-dom'
import { RequireRole } from '@/app/RequireRole.jsx'
import { RequireModule } from '@/app/RequireModule.jsx'
import { lazyPage } from './lazy.jsx'

const AiToolsPage = lazyPage(() => import('@/features/ai-guard/tools/AiToolsPage.jsx'))
const AiRulesPage = lazyPage(() => import('@/features/ai-guard/rules/AiRulesPage.jsx'))
const AiProofPage = lazyPage(() => import('@/features/ai-guard/proof/AiProofPage.jsx'))

export const aiRoutes = (
  <>
    <Route element={<RequireRole need="auditor" />}>
      <Route element={<RequireModule module="ai_guard" />}>
        <Route path="/ai/tools" element={<AiToolsPage />} />
        <Route path="/ai/rules" element={<AiRulesPage />} />
        <Route path="/ai/proof" element={<AiProofPage />} />
      </Route>
    </Route>
  </>
)
