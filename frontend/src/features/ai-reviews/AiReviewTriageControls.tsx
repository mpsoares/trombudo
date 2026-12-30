import { useEffect, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Ticket } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { formatDateTime } from '@/lib/format'
import { TicketLink } from '@/features/findings/TicketLink'
import { useTicketDestination } from '@/lib/use-work-item-destinations'
import { validationFor } from './triage-feedback'

export const TRIAGE_STATUSES = ['Open', 'Confirmed', 'FalsePositive', 'RiskAccepted', 'Fixed'] as const
export type TriageStatus = (typeof TRIAGE_STATUSES)[number]

export function triageLabel(status?: string | null): string {
  switch (status) {
    case 'Confirmed':
      return 'Confirmed'
    case 'FalsePositive':
      return 'False positive'
    case 'RiskAccepted':
      return 'Risk accepted'
    case 'Fixed':
      return 'Fixed'
    default:
      return 'Open'
  }
}

export function triageBadgeVariant(status?: string | null): 'default' | 'secondary' | 'destructive' | 'outline' {
  switch (status) {
    case 'Confirmed':
      return 'destructive'
    case 'Fixed':
      return 'secondary'
    case 'FalsePositive':
    case 'RiskAccepted':
      return 'outline'
    default:
      return 'default'
  }
}

export function WorkItemBadge({
  workItemId,
  workItemUrl,
  workItemProvider,
  workItemStatus,
}: {
  workItemId?: string | null
  workItemUrl?: string | null
  workItemProvider?: string | null
  workItemStatus?: string | null
}) {
  if (workItemId) return <TicketLink workItemId={workItemId} workItemUrl={workItemUrl} workItemProvider={workItemProvider} />
  if (workItemStatus === 'Queued') {
    return <Badge variant="default" title="Waiting for delivery to the selected provider.">Work item queued</Badge>
  }
  if (workItemStatus === 'Failed') {
    return <Badge variant="destructive" title="Work item creation dead-lettered. Retry from Admin → Operations.">Work item failed</Badge>
  }
  return null
}

export function AiReviewTriageControls({
  findingId,
  projectId,
  triageStatus,
  validationOutcome,
  triageNote,
  triagedBy,
  triagedAt,
  workItemId,
  workItemUrl,
  workItemProvider,
  workItemStatus,
}: {
  findingId: string
  projectId: string
  triageStatus?: string | null
  validationOutcome?: string | null
  triageNote?: string | null
  triagedBy?: string | null
  triagedAt?: string | null
  workItemId?: string | null
  workItemUrl?: string | null
  workItemProvider?: string | null
  workItemStatus?: string | null
}) {
  const queryClient = useQueryClient()
  const { canDecideAppSec } = useAuth()
  const destination = useTicketDestination(projectId)
  const [status, setStatus] = useState<string>(triageStatus || 'Open')
  const [validation, setValidation] = useState<string>()
  const [note, setNote] = useState<string>(triageNote ?? '')
  const [feedback, setFeedback] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null)

  useEffect(() => {
    setFeedback(null)
  }, [findingId, canDecideAppSec])

  useEffect(() => {
    setStatus(triageStatus || 'Open')
    setValidation(undefined)
    setNote(triageNote ?? '')
  }, [findingId, triageStatus, validationOutcome, triageNote, canDecideAppSec])

  function refreshFindings() {
    void queryClient.invalidateQueries({ queryKey: ['ai-review-findings'] })
    void queryClient.invalidateQueries({ queryKey: ['ai-review-detail'] })
  }

  const triageMutation = useMutation({
    mutationFn: async () => {
      const { data, error, response } = await apiClient.PATCH('/api/v1/ai-reviews/findings/{findingId}', {
        params: { path: { findingId } },
        body: { triageStatus: status, triageNote: note.trim() || null, validationOutcome: validation },
      })
      if (error || !data) {
        if (response.status === 403) refreshFindings()
        throw new Error(extractErrorMessage(error, 'Could not save triage decision.'))
      }
    },
    onSuccess: () => {
      setFeedback({ kind: 'ok', text: 'Triage saved.' })
      refreshFindings()
    },
    onError: (err) => {
      setFeedback({ kind: 'err', text: err instanceof Error ? err.message : 'Could not save triage decision.' })
    },
  })

  const workItemMutation = useMutation({
    mutationFn: async () => {
      const { data, error } = await apiClient.POST('/api/v1/ai-reviews/findings/{findingId}/work-item', {
        params: { path: { findingId } },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Could not queue the work item.'))
      }
      return data
    },
    onSuccess: () => {
      setFeedback({ kind: 'ok', text: 'Work item queued for delivery.' })
      refreshFindings()
    },
    onError: (err) => {
      setFeedback({ kind: 'err', text: err instanceof Error ? err.message : 'Could not queue work item.' })
    },
  })

  const effectiveStatus = triageStatus || 'Open'
  const readOnly = effectiveStatus === 'RiskAccepted' && !canDecideAppSec
  const choices = TRIAGE_STATUSES.filter((value) => canDecideAppSec || value !== 'RiskAccepted')
  const canCreateWorkItem = effectiveStatus === 'Confirmed' && !workItemId && workItemStatus === 'None'
  const outcome = validation ?? validationFor(status, validationOutcome)
  const dirty = status !== effectiveStatus || outcome !== validationOutcome || note.trim() !== (triageNote ?? '').trim()

  return (
    <div className="space-y-2 border-t pt-3">
      <div className="flex flex-wrap items-center gap-2">
        {readOnly ? (
          <div className="min-w-0 flex-1 text-sm">
            <p className="text-xs">Validation: {outcome}</p>
            {triageNote && <p className="whitespace-pre-wrap break-words">{triageNote}</p>}
            <p className="text-xs text-muted-foreground">Only an AppSec Auditor, Auditor or Admin can change this risk acceptance or its note.</p>
          </div>
        ) : (
          <>
            <Select
              aria-label="Triage status"
              value={status}
              onChange={(e) => {
                setStatus(e.target.value)
                setValidation(undefined)
                setFeedback(null)
              }}
              className="h-8 w-40 text-xs"
            >
              {choices.map((value) => (
                <option key={value} value={value}>
                  {triageLabel(value)}
                </option>
              ))}
            </Select>
            <label className="flex items-center gap-2 text-xs">
              Validation
              <Select
                aria-label="Validation outcome"
                value={outcome}
                disabled={status === 'Confirmed' || status === 'FalsePositive'}
                onChange={event => {
                  setValidation(event.target.value)
                  setFeedback(null)
                }}
                className="h-8 w-36 text-xs"
              >
                <option value="Unknown">Unknown</option>
                <option value="Confirmed">Confirmed</option>
                {status === 'FalsePositive' && <option value="FalsePositive">False positive</option>}
              </Select>
            </label>
            <Input
              aria-label="Triage note"
              value={note}
              maxLength={1000}
              onChange={(e) => {
                setNote(e.target.value)
                setFeedback(null)
              }}
              placeholder="Optional triage note"
              className="h-8 min-w-48 flex-1 text-xs"
            />
            <Button
              type="button"
              size="sm"
              variant={dirty ? 'default' : 'outline'}
              disabled={triageMutation.isPending || (!canDecideAppSec && status === 'RiskAccepted')}
              onClick={() => triageMutation.mutate()}
            >
              {triageMutation.isPending ? 'Saving…' : 'Save triage'}
            </Button>
          </>
        )}
        {canCreateWorkItem && (
          <Button
            type="button"
            size="sm"
            variant="secondary"
            disabled={workItemMutation.isPending || Boolean(destination?.blocked)}
            onClick={() => workItemMutation.mutate()}
          >
            <Ticket className="mr-1.5 h-3.5 w-3.5" />
            {workItemMutation.isPending ? 'Queuing…' : 'Create Work Item'}
          </Button>
        )}
        <WorkItemBadge workItemId={workItemId} workItemUrl={workItemUrl} workItemProvider={workItemProvider} workItemStatus={workItemStatus} />
      </div>
      {canCreateWorkItem && (destination?.blocked || destination?.name) && (
        <p className="text-xs text-muted-foreground [overflow-wrap:anywhere]">
          {destination.blocked ? `No work item can be created: ${destination.blocked}` : `The work item goes to ${destination.name}.`}
        </p>
      )}
      {(triagedBy || feedback) && (
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          {triagedBy && (
            <span className="text-muted-foreground">
              Last triaged by {triagedBy}
              {triagedAt ? ` · ${formatDateTime(triagedAt)}` : ''}
            </span>
          )}
          {feedback && (
            <span
              role={feedback.kind === 'err' ? 'alert' : 'status'}
              className={feedback.kind === 'err' ? 'text-destructive' : 'text-emerald-700'}
            >
              {feedback.text}
            </span>
          )}
        </div>
      )}
    </div>
  )
}
