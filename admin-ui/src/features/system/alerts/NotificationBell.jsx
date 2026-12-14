import { useQuery } from '@tanstack/react-query'
import { BellIcon } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useNavigate } from 'react-router-dom'
import { Button } from '@/components/ui/button'
import { getNotificationInbox } from '@/shared/lib/adminApi.js'
import { cn } from '@/lib/utils'

/** Header bell: open problems, red when any is critical. Opens the inbox. */
export default function NotificationBell() {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const q = useQuery({
    queryKey: ['admin', 'notifications', 'inbox', 'open'],
    queryFn: () => getNotificationInbox('open'),
    staleTime: 15_000,
    refetchInterval: 30_000,
  })
  const counts = q.data?.counts ?? {}
  const open = Object.values(counts).reduce((a, b) => a + Number(b || 0), 0)
  const critical = Number(counts.critical || 0) > 0
  const label = open ? t('notifications.bellOpen', { count: open }) : t('notifications.bellNone')

  return (
    <Button
      type="button"
      variant="ghost"
      size="icon-sm"
      className="relative"
      onClick={() => navigate('/alerts')}
      aria-label={label}
      title={label}
    >
      <BellIcon className="size-5" />
      {open > 0 ? (
        <span
          className={cn(
            'absolute -top-1 end-0 min-w-4 rounded-full px-1 text-center text-[10px] leading-4 font-semibold text-[var(--on-fill)]',
            critical ? 'bg-block-fill' : 'bg-safe-fill',
          )}
        >
          {open > 99 ? '99+' : open}
        </span>
      ) : null}
    </Button>
  )
}
