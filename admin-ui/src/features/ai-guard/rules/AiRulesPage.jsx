import { useTranslation } from 'react-i18next'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useAuth } from '@/app/AuthContext.jsx'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import { State } from '@/components/ksar/State.jsx'
import { TableSkeleton } from '@/components/ksar/Table.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { aiGuardKeys, useAiRules, useAiTools } from '../api.js'
import { rulesErrorKey } from '../lib/rulesForm.js'
import { ActionsGrid } from './ActionsGrid.jsx'
import { Exceptions } from './Exceptions.jsx'
import { KeywordRules } from './KeywordRules.jsx'

export default function AiRulesPage() {
  const { t } = useTranslation()
  const { canPolicyEdit } = useAuth()
  const toast = useToast()
  const qc = useQueryClient()
  const rulesQ = useAiRules()
  const toolsQ = useAiTools() // tool names for the per-tool overrides; the page works without them
  const data = rulesQ.data

  const save = useMutation({
    mutationFn: (fn) => fn(),
    onSuccess: () => qc.invalidateQueries({ queryKey: aiGuardKeys.rules }),
    onError: (error) => {
      void qc.invalidateQueries({ queryKey: aiGuardKeys.rules })
      const known = rulesErrorKey(error)
      toast(known ? t(known.key, known.params) : `${t('ai.rules.saveFailed')} ${formatApiError(error)}`)
    },
  })
  /** Runs one write; resolves true when it was saved (the server's error text never reaches the log). */
  const write = (fn) => save.mutateAsync(fn).then(() => true, () => false)
  const shared = { data, canEdit: Boolean(canPolicyEdit), write, pending: save.isPending }

  return (
    <StandardPage title={t('ai.rules.title')} subtitle={t('ai.rules.subtitle')}>
      {rulesQ.isPending ? <TableSkeleton columns={5} label={t('ai.rules.loading')} /> : null}
      {rulesQ.isError ? (
        <State kind="error" title={t('ai.rules.loadError')} onAction={() => rulesQ.refetch()}>
          {formatApiError(rulesQ.error)}
        </State>
      ) : null}
      {data ? (
        <>
          <ActionsGrid {...shared} apps={toolsQ.data?.apps ?? []} />
          <KeywordRules {...shared} />
          <Exceptions {...shared} />
        </>
      ) : null}
    </StandardPage>
  )
}
