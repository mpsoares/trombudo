import { Ticket } from 'lucide-react'
import { useWorkItemDestinations } from '@/lib/use-work-item-destinations'
import { cn } from '@/lib/utils'
import { workItemLink } from '@/lib/work-items'

/** A ticket that opens at the provider that holds it, also after a switch. Plain text when its address is unknown. */
export function TicketLink({ projectId, workItemId, workItemUrl, workItemProvider, className }: {
  projectId?: string
  workItemId: string
  workItemUrl?: string | null
  workItemProvider?: string | null
  className?: string
}) {
  const bases = useWorkItemDestinations()
  const azureBase = projectId ? bases.data?.projects[projectId] ?? bases.data?.default : null
  const { label, href, provider } = workItemLink({ id: workItemId, url: workItemUrl, provider: workItemProvider, azureBase })
  const style = cn(
    'inline-flex max-w-full items-center gap-1 rounded-md border border-blue-200 bg-blue-50 px-2 py-0.5 font-mono text-xs font-semibold text-blue-700 [overflow-wrap:anywhere]',
    className,
  )
  const content = <><Ticket className="h-3 w-3 shrink-0" aria-hidden />{label}</>
  if (!href) return <span className={style}>{content}</span>
  return (
    <a
      className={cn(style, 'underline-offset-2 hover:underline')}
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      aria-label={`Ticket ${label}, opens ${provider} in a new tab`}
    >
      {content}
    </a>
  )
}
