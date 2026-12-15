import { useParams } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { PageHead } from '@/components/ksar/PageHead.jsx'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import { State } from '@/components/ksar/State.jsx'
import { LongTask } from '@/shared/ui/LongTask.jsx'
import { cancelTask, getTask } from './api.js'

export default function TaskDetailPage() {
  const { id } = useParams()
  const { t } = useTranslation()
  const qc = useQueryClient()
  const query = useQuery({
    queryKey: ['tasks', 'detail', id],
    queryFn: () => getTask(id),
    enabled: Boolean(id),
    refetchInterval: (q) => {
      const st = q.state.data?.state
      return st === 'running' || st === 'waiting' ? 2000 : false
    },
  })
  const cancelMut = useMutation({
    mutationFn: () => cancelTask(id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['tasks'] })
    },
  })

  if (query.isLoading) return <StandardPage><State kind="loading" /></StandardPage>
  if (query.isError || !query.data) {
    return (
      <StandardPage>
        <State kind="error" title={t('tasks.errorTitle')}>
          {t('tasks.errorBody')}
        </State>
      </StandardPage>
    )
  }

  const task = query.data
  return (
    <StandardPage>
      <PageHead title={t('tasks.detailTitle')} />
      <LongTask
        task={task}
        size="page"
        onCancel={task.cancellable ? () => cancelMut.mutate() : undefined}
      />
    </StandardPage>
  )
}
