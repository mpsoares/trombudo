import { useQuery } from '@tanstack/react-query'
import type { components } from '@/api/schema'
import { Dialog } from '@/components/ui/dialog'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { FindingDrawer } from './FindingDrawer'

type Finding = components['schemas']['FindingListItem']

/**
 * The drawer for the finding named in the address. It loads the finding by id, so a link works whatever the list shows.
 * `row` is the same finding from the list, if it is there, to open the drawer at once.
 */
export function LinkedFindingDrawer({ id, row, slaIncludesNonProduction, onClose, onTicket, onSuppress }: {
  id: string
  row?: Finding
  slaIncludesNonProduction?: boolean
  onClose: () => void
  onTicket: (finding: Finding) => void
  onSuppress: (finding: Finding) => void
}) {
  const query = useQuery({
    queryKey: ['finding', id],
    retry: false,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/findings/{id}', { params: { path: { id } } })
      if (error || !data) throw new Error(extractErrorMessage(error, 'This finding could not be loaded. Check the link.'))
      return data
    },
  })
  const finding: Finding | undefined = query.data ?? row
  if (!finding) {
    return (
      <Dialog open onClose={onClose} title="Finding">
        {query.isError
          ? <p role="alert" className="text-sm text-destructive">{query.error.message}</p>
          : <p role="status" className="text-sm text-muted-foreground">Loading the finding…</p>}
      </Dialog>
    )
  }
  return (
    <FindingDrawer
      key={id}
      finding={finding}
      slaIncludesNonProduction={slaIncludesNonProduction}
      onClose={onClose}
      onTicket={() => onTicket(finding)}
      onSuppress={() => onSuppress(finding)}
    />
  )
}
