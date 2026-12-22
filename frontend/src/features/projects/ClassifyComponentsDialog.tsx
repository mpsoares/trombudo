import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import {
  classificationLabel,
  totalComponentOpenFindings,
  type ComponentClassification,
  type ProjectComponentItem,
} from '@/features/projects/ComponentPrimitives'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { toNumber } from '@/lib/format'

/** More ids than this do not fit safely in a request URL. */
const MAX_IDS_IN_QUERY = 100

/** Mount it only while open, so every use starts with an empty form. */
export function ClassifyComponentsDialog({
  projectId,
  slaIncludesNonProduction,
  components,
  onClose,
  onDone,
}: {
  projectId: string
  slaIncludesNonProduction: boolean
  components: ProjectComponentItem[]
  onClose: () => void
  onDone: (message: string) => void
}) {
  const queryClient = useQueryClient()
  const [target, setTarget] = useState<ComponentClassification | 'clear'>(
    components.every((c) => c.effective === 'Production') ? 'Test' : 'Production',
  )
  const [reason, setReason] = useState('')
  const ids = components.map((c) => c.id)
  const plural = components.length === 1 ? '' : 's'

  // Adding up the components' own counts would count a shared finding several times.
  const canCountExactly = ids.length <= MAX_IDS_IN_QUERY
  const openCountQuery = useQuery({
    queryKey: ['projects', projectId, 'findings', 'open-count', ids],
    enabled: canCountExactly,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/projects/{id}/findings', {
        params: {
          path: { id: projectId },
          query: { status: 'Open', componentId: ids.join(','), page: 1, pageSize: 1 },
        },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to count findings'))
      }
      return toNumber(data.totalCount)
    },
  })
  const upperBound = components.reduce((sum, c) => sum + totalComponentOpenFindings(c.openFindings), 0)
  const openFindingsText =
    openCountQuery.data !== undefined
      ? `${openCountQuery.data} open finding${openCountQuery.data === 1 ? '' : 's'}`
      : canCountExactly && openCountQuery.isPending
        ? 'Counting open findings'
        : `At most ${upperBound} open findings`

  const mutation = useMutation({
    mutationFn: async () => {
      const { data, error } = await apiClient.PUT('/api/v1/projects/{id}/components/classification', {
        params: { path: { id: projectId } },
        body: {
          componentIds: ids,
          classification: target === 'clear' ? null : target,
          reason: reason.trim() || null,
        },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to update component type'))
      }
      return data
    },
    onSuccess: (updated) => {
      void queryClient.invalidateQueries({ queryKey: ['projects'] })
      void queryClient.invalidateQueries({ queryKey: ['sla-metrics'] })
      onDone(`Updated the type of ${updated.length} component${updated.length === 1 ? '' : 's'}.`)
    },
  })

  const reasonRequired = target !== 'clear'
  const canConfirm =
    components.length > 0 && !mutation.isPending && (!reasonRequired || reason.trim().length > 0)

  return (
    <Dialog
      open
      onClose={onClose}
      title="Change component type"
      description={
        components.length === 1
          ? components[0].path || components[0].name
          : `${components.length} selected components.`
      }
      className="max-w-lg"
    >
      <form
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault()
          if (canConfirm) mutation.mutate()
        }}
      >
        <div className="space-y-1.5">
          <label htmlFor="comp-target-class" className="text-sm font-medium">
            Type
          </label>
          <Select
            id="comp-target-class"
            value={target}
            onChange={(e) => setTarget(e.target.value as ComponentClassification | 'clear')}
          >
            <option value="Production">Production</option>
            <option value="Test">Test</option>
            <option value="DevOnly">Dev-only</option>
            <option value="clear">Clear override (use CLI suggestion)</option>
          </Select>
        </div>

        <div className="space-y-1.5">
          <label htmlFor="comp-reason" className="text-sm font-medium">
            Reason {reasonRequired ? '*' : '(optional)'}
          </label>
          <Input
            id="comp-reason"
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            maxLength={1000}
            required={reasonRequired}
            placeholder="Why is this the right type? Kept in the audit log."
          />
        </div>

        <div className="rounded-md border bg-muted/30 p-3 text-xs text-muted-foreground">
          <p className="font-medium text-foreground">
            {openFindingsText} linked to the selected component{plural}.
          </p>
          <p className="mt-1">
            {slaIncludesNonProduction
              ? 'This repository counts test and dev-only components toward SLA, so changing the type does not change SLA eligibility.'
              : target === 'Production'
                ? 'Production findings count toward SLA and the health score, with a fresh SLA clock starting now.'
                : target === 'clear'
                  ? 'The type goes back to the CLI suggestion and SLA eligibility is recalculated.'
                  : `${classificationLabel(target)} findings leave SLA and the health score, known exploited ones included, unless a production component uses the same package.`}
          </p>
        </div>

        {mutation.isError && (
          <div
            role="alert"
            className="rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive"
          >
            {mutation.error instanceof Error ? mutation.error.message : 'Failed to update component type'}
          </div>
        )}

        <div className="flex justify-end gap-2 pt-2">
          <Button type="button" variant="outline" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" disabled={!canConfirm}>
            {mutation.isPending ? 'Saving…' : 'Confirm'}
          </Button>
        </div>
      </form>
    </Dialog>
  )
}
