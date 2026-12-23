import { Bell } from 'lucide-react'
import { Link } from '@/lib/router'
import { isUnread, useNotifications, useReadUntil } from './useNotifications'

export function NotificationBell() {
  const items = useNotifications().data ?? []
  const [readUntil] = useReadUntil()
  const unread = items.filter((item) => isUnread(item.occurredAt, readUntil)).length

  return (
    <Link
      to="/notifications"
      aria-label={unread > 0 ? `Notifications, ${unread} unread` : 'Notifications'}
      title="Notifications"
      className="relative inline-flex h-8 w-8 items-center justify-center rounded-md text-muted-foreground hover:bg-accent hover:text-accent-foreground"
    >
      <Bell className="h-4 w-4" />
      {unread > 0 && (
        <span
          aria-hidden
          className="absolute -right-1 -top-1 min-w-4 rounded-full bg-destructive px-1 text-center text-[10px] font-semibold leading-4 text-white"
        >
          {unread > 9 ? '9+' : unread}
        </span>
      )}
    </Link>
  )
}
