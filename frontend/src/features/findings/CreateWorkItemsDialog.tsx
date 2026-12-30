import { useCallback, useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import type { components } from '@/api/schema'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { toNumber } from '@/lib/format'
import { providerName, workItemLink } from '@/lib/work-items'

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
        {destination.projectName}: 1 {destination.workItemType ?? 'issue'} for {plural(destination.findingIds.length, 'finding')}
      </p>
      <p className="text-xs text-muted-foreground">
        {destination.repository ?? [destination.azureProject, destination.organizationUrl].filter(Boolean).join(' · ')}
      </p>
      {paths.length > 0 && <p className="text-xs text-muted-foreground">{paths.join(' · ')}</p>}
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
    mutationFn: async (destinations: WorkItemDestination[]): Promise<CreateWorkItemsResult> => {
      const created: string[] = []
      const failed: string[] = []
      // One at a time: the portal refuses a second request to the provider while one is running.
      for (const [index, { projectName, findingIds: ids }] of destinations.entries()) {
        setProgress(index + 1)
        try {
          const { data, error } = await apiClient.POST('/api/v1/findings/work-items', { body: { findingIds: ids } })
          if (error || !data) {
            throw new Error(extractErrorMessage(error, 'Failed to create work item'))
          }
          const { label } = workItemLink({ id: data.workItemId, url: data.workItemUrl, provider: data.workItemProvider })
          created.push(`${label} for ${plural(data.findingIds.length, 'finding')} in ${projectName}`)
        } catch (err) {
          failed.push(`${projectName}: ${err instanceof Error ? err.message : 'Failed to create work item'}`)
        }
      }
      return {
        notice: created.length > 0 ? `Created ${plural(created.length, 'work item')}: ${created.join(', ')}.` : null,
        error: failed.length > 0 ? `${plural(failed.length, 'work item')} could not be created. ${failed.join(' ')}` : null,
      }
    },
    onSuccess: onDone,
  })

  const { isPending: isCreating } = create
  const close = useCallback(() => {
    if (!isCreating) onClose()
  }, [isCreating, onClose])

  const data = preview.data
  const noun = data?.provider === 'GitHub' ? 'issue' : 'work item'
  const destinations = data?.destinations ?? []
  const readyCount = destinations.reduce((sum, d) => sum + d.findingIds.length, 0)
  const withoutDestination = toNumber(data?.withoutDestinationCount)
  const alreadyLinked = toNumber(data?.alreadyLinkedCount)
  const missing = data ? findingIds.length - readyCount - withoutDestination - alreadyLinked : 0

  return (
    <Dialog open title={data && data.provider !== 'None' ? `Create ${providerName(data.provider)} ${noun}s?` : 'Create work items?'} onClose={close}>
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
              {destinations.length > 0
                ? `This creates ${plural(destinations.length, noun)} for ${plural(readyCount, 'finding')}${destinations.length > 1 ? ', one per project' : ''}. You cannot undo this from the portal.`
                : 'There is nothing to create.'}
            </p>
            {destinations.length > 0 && (
              <ul className="max-h-64 space-y-2 overflow-y-auto">
                {destinations.map((d) => (
                  <Destination key={d.findingIds[0]} destination={d} />
                ))}
              </ul>
            )}
            {withoutDestination > 0 && (
              <div className="space-y-1 rounded-md border border-amber-300 bg-amber-50 p-3 text-xs text-amber-900 [overflow-wrap:anywhere]">
                <p>{plural(withoutDestination, 'finding')} skipped. An Admin can change this under Integrations &amp; System.</p>
                <ul className="max-h-40 list-disc overflow-y-auto pl-4">
                  {data.blocked.map((project) => <li key={project.projectName}>{project.projectName}: {project.reason}</li>)}
                </ul>
              </div>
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
          <Button type="button" variant="outline" disabled={isCreating} onClick={close}>
            Cancel
          </Button>
          <Button type="button" disabled={destinations.length === 0 || isCreating} onClick={() => create.mutate(destinations)}>
            {isCreating
              ? `Creating ${progress} of ${destinations.length}…`
              : `Create ${plural(destinations.length, noun)}`}
          </Button>
        </div>
      </div>
    </Dialog>
  )
}
