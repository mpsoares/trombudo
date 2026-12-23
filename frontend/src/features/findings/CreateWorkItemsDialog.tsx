import { useCallback, useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import type { components } from '@/api/schema'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { toNumber } from '@/lib/format'

type WorkItemDestination = components['schemas']['WorkItemDestination']

export interface CreateWorkItemsResult {
  notice: string | null
  error: string | null
}

function plural(count: number, noun: string): string {
  return `${count} ${noun}${count === 1 ? '' : 's'}`
}

function Destination({ destination }: { destination: WorkItemDestination }) {
  const paths = [
    destination.areaPath && `Area: ${destination.areaPath}`,
    destination.iterationPath && `Iteration: ${destination.iterationPath}`,
  ].filter(Boolean)
  return (
    <li className="space-y-1 rounded-md border p-3 text-sm [overflow-wrap:anywhere]">
      <p className="font-medium">
        {destination.findingIds.length} × {destination.workItemType} in {destination.azureProject}
      </p>
      <p className="text-xs text-muted-foreground">{destination.organizationUrl}</p>
      {paths.length > 0 && <p className="text-xs text-muted-foreground">{paths.join(' · ')}</p>}
      <p className="text-xs text-muted-foreground">For: {destination.projectNames.join(', ')}</p>
    </li>
  )
}

/** Every way to create tickets from findings goes through this dialog, because a ticket cannot be undone from the portal. */
export function CreateWorkItemsDialog({ findingIds, onClose, onDone }: {
  findingIds: string[]
  onClose: () => void
  onDone: (result: CreateWorkItemsResult) => void
}) {
  const [progress, setProgress] = useState(0)

  const preview = useQuery({
    queryKey: ['work-item-preview', findingIds],
    // An admin can change the destination at any time, so never show a remembered one.
    gcTime: 0,
    staleTime: 0,
    refetchOnWindowFocus: false,
    queryFn: async () => {
      const { data, error } = await apiClient.POST('/api/v1/findings/work-items/preview', { body: { findingIds } })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to check the ticket destination'))
      }
      return data
    },
  })

  const create = useMutation({
    mutationFn: async (ids: string[]): Promise<CreateWorkItemsResult> => {
      const created: string[] = []
      const linked: string[] = []
      let failed = 0
      let lastError = ''
      for (const [index, findingId] of ids.entries()) {
        setProgress(index + 1)
        try {
          const { data, error } = await apiClient.POST('/api/v1/findings/{findingId}/work-item', {
            params: { path: { findingId } },
          })
          if (error || !data) {
            throw new Error(extractErrorMessage(error, 'Failed to create work item'))
          }
          ;(data.alreadyExisted ? linked : created).push(`#${data.workItemId}`)
        } catch (err) {
          failed++
          lastError = err instanceof Error ? err.message : 'Failed to create work item'
        }
      }
      const parts = [
        created.length > 0 && `Created ${plural(created.length, 'work item')}: ${created.join(', ')}.`,
        linked.length > 0 && `Already linked: ${linked.join(', ')}.`,
      ].filter(Boolean)
      return {
        notice: parts.join(' ') || null,
        error: failed > 0 ? `${plural(failed, 'work item')} could not be created: ${lastError}` : null,
      }
    },
    onSuccess: onDone,
  })

  const { isPending: isCreating } = create
  const close = useCallback(() => {
    if (!isCreating) onClose()
  }, [isCreating, onClose])

  const data = preview.data
  const readyIds = data?.destinations.flatMap((d) => d.findingIds) ?? []
  const withoutDestination = toNumber(data?.withoutDestinationCount)
  const alreadyLinked = toNumber(data?.alreadyLinkedCount)
  const missing = data ? findingIds.length - readyIds.length - withoutDestination - alreadyLinked : 0

  return (
    <Dialog open title="Create Azure DevOps work items?" onClose={close}>
      <div className="space-y-4">
        {preview.isPending && <p className="text-sm text-muted-foreground">Checking the destination…</p>}
        {preview.isError && (
          <p role="alert" className="rounded-md border border-destructive/30 bg-destructive/5 p-3 text-sm text-destructive">
            {preview.error instanceof Error ? preview.error.message : 'Failed to check the ticket destination'}
          </p>
        )}
        {data && (
          <>
            <p className="text-sm">
              {readyIds.length > 0
                ? `This creates ${plural(readyIds.length, 'work item')}${readyIds.length > 1 ? ', one per finding' : ''}. You cannot undo this from the portal.`
                : 'There is nothing to create.'}
            </p>
            {data.destinations.length > 0 && (
              <ul className="max-h-64 space-y-2 overflow-y-auto">
                {data.destinations.map((d) => (
                  <Destination key={d.findingIds[0]} destination={d} />
                ))}
              </ul>
            )}
            {withoutDestination > 0 && (
              <p className="rounded-md border border-amber-300 bg-amber-50 p-3 text-xs text-amber-900 [overflow-wrap:anywhere]">
                {plural(withoutDestination, 'finding')} skipped: Azure DevOps is not set up or is disabled for{' '}
                {data.projectsWithoutDestination.join(', ')}. An Admin can change this under Integrations &amp; System.
              </p>
            )}
            {alreadyLinked > 0 && (
              <p className="text-xs text-muted-foreground">{plural(alreadyLinked, 'finding')} skipped: already linked to a work item.</p>
            )}
            {missing > 0 && (
              <p className="text-xs text-muted-foreground">{plural(missing, 'finding')} skipped: no longer in the portal.</p>
            )}
          </>
        )}
        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" autoFocus disabled={isCreating} onClick={close}>
            Cancel
          </Button>
          <Button type="button" disabled={readyIds.length === 0 || isCreating} onClick={() => create.mutate(readyIds)}>
            {isCreating
              ? `Creating ${progress} of ${readyIds.length}…`
              : `Create ${plural(readyIds.length, 'work item')}`}
          </Button>
        </div>
      </div>
    </Dialog>
  )
}
