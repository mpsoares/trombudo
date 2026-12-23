import { useQuery } from '@tanstack/react-query'
import { Ticket } from 'lucide-react'
import { cn } from '@/lib/utils'
import { apiClient, extractErrorMessage } from '@/lib/api-client'

/** A ticket number that opens the work item in Azure DevOps. Plain text when no Azure DevOps project is configured. */
export function TicketLink({ projectId, workItemId, className }: {
  projectId: string
  workItemId: string
  className?: string
}) {
  const bases = useQuery({
    queryKey: ['work-items', 'link-bases'],
    staleTime: 5 * 60 * 1000,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/work-items/link-bases')
      if (error || !data) throw new Error(extractErrorMessage(error, 'Failed to load the Azure DevOps address'))
      return data
    },
  })
  const base = bases.data?.projects[projectId] ?? bases.data?.default
  const style = cn(
    'inline-flex items-center gap-1 rounded-md border border-blue-200 bg-blue-50 px-2 py-0.5 font-mono text-xs font-semibold text-blue-700',
    className,
  )
  const label = <><Ticket className="h-3 w-3" aria-hidden />#{workItemId}</>
  if (!base?.startsWith('https://')) return <span className={style}>{label}</span>
  return (
    <a
      className={cn(style, 'underline-offset-2 hover:underline')}
      href={base + encodeURIComponent(workItemId)}
      target="_blank"
      rel="noopener noreferrer"
      aria-label={`Ticket ${workItemId}, opens Azure DevOps in a new tab`}
    >
      {label}
    </a>
  )
}
