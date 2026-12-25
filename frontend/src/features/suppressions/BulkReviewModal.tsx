import { useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { Textarea } from '@/components/ui/textarea'
import { GATE_NOTE, RuleStatusChips } from '@/features/suppressions/SuppressionTaxonomy'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { formatDateTime } from '@/lib/format'
import { Requester } from './Requester'

type SuppressionResponse = components['schemas']['SuppressionResponse']
type SuppressionReviewDecision = components['schemas']['SuppressionReviewDecision']

interface BulkReviewModalProps {
  requests: SuppressionResponse[]
  decision: SuppressionReviewDecision
  onClose: () => void
  onReviewed: () => void
}

/** One decision and comment for several requests. The server applies it to all of them or to none. */
export function BulkReviewModal({ requests, decision, onClose, onReviewed }: BulkReviewModalProps) {
  const queryClient = useQueryClient()
  const [comment, setComment] = useState('')

  const approving = decision === 'Approve'
  const count = `${requests.length} ${requests.length === 1 ? 'request' : 'requests'}`
  const lapsed = requests.filter((r) => new Date(r.expiresAt).getTime() <= Date.now())
  const gateOverrides = requests.filter((r) => r.evaluation?.overridesPolicyGate).length
  const unmatched = requests.filter((r) => r.evaluation?.match === 'Unmatched').length
  const global = requests.filter((r) => !r.projectId).length

  const review = useMutation({
    mutationFn: async () => {
      const { error } = await apiClient.POST('/api/v1/suppressions/review', {
        body: { ids: requests.map((r) => r.id), decision, comment: comment.trim() || null },
      })
      if (error) throw new Error(extractErrorMessage(error, 'Failed to submit the review'))
    },
    onSuccess: onReviewed,
    // Also after a failure: someone else may have reviewed one of these, and the queue should show that.
    onSettled: () => {
      void queryClient.invalidateQueries({ queryKey: ['suppressions'] })
      void queryClient.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })

  return (
    <Dialog
      open
      onClose={onClose}
      title={`${approving ? 'Approve' : 'Reject'} ${count}`}
      description="The same decision and comment are recorded in the audit log for each request."
      className="max-w-2xl"
    >
      <form
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault()
          review.mutate()
        }}
      >
        {/* The list is live: requests decided elsewhere drop out. Stay open when none are left, so an error is not lost. */}
        {requests.length === 0 && (
          <p className="text-sm text-muted-foreground">None of the selected requests are waiting any more.</p>
        )}
        {requests.length > 0 && <ul className="max-h-64 divide-y overflow-y-auto rounded-md border text-xs" tabIndex={0} aria-label="Requests in this review">
          {requests.map((r) => (
            <li key={r.id} className="space-y-1 p-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="break-all font-mono font-semibold">{r.targetValue}</span>
                <Badge variant={r.projectSlug ? 'outline' : 'secondary'}>{r.projectSlug ?? 'Global'}</Badge>
              </div>
              <p className="text-muted-foreground">
                <Requester request={r} className="font-normal" /> • {r.reasonType} • until {formatDateTime(r.expiresAt)}
              </p>
              <p>{r.justification}</p>
              <RuleStatusChips suppression={r} />
            </li>
          ))}
        </ul>}
        {requests.some((r) => r.requestedFromBranch != null) && (
          <p className="text-xs text-muted-foreground">
            Unverified names come from rule files in the repositories. An approval applies to every branch of the project.
          </p>
        )}

        {approving && lapsed.length > 0 && (
          <div role="alert" className="rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive">
            Past the requested expiry, so not approvable here: {lapsed.map((r) => r.targetValue).join(', ')}. Deselect
            {lapsed.length === 1 ? ' it' : ' them'}, or approve one by one with a new expiry.
          </div>
        )}
        {approving && gateOverrides > 0 && (
          <div role="alert" className="rounded-md border border-red-200 bg-red-50 p-3 text-xs text-red-900">
            <p className="font-semibold">
              {gateOverrides} of {count} would override the policy gate.
            </p>
            <p className="mt-0.5">{GATE_NOTE}</p>
          </div>
        )}
        {approving && (global > 0 || unmatched > 0) && (
          <ul className="space-y-0.5 rounded-md border border-amber-200 bg-amber-50 p-3 text-xs text-amber-900">
            {global > 0 && <li>{global} of {count} would apply to every project.</li>}
            {unmatched > 0 && <li>{unmatched} of {count} would match no finding right now.</li>}
          </ul>
        )}
        {approving && (
          <p className="text-xs text-muted-foreground">Each approval lasts until the expiry its request asked for.</p>
        )}

        <div className="space-y-1.5">
          <label htmlFor="bulk-comment" className="text-sm font-medium">
            Review Comment {approving ? '(optional)' : '*'}
          </label>
          <Textarea
            id="bulk-comment"
            required={!approving}
            maxLength={1000}
            value={comment}
            onChange={(e) => setComment(e.target.value)}
            placeholder={approving ? 'Optional note, recorded for each request…' : 'Explain why these requests are being rejected…'}
          />
        </div>

        {review.isError && (
          <div role="alert" className="rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive">
            {review.error.message}
          </div>
        )}

        <div className="flex justify-end gap-2 pt-2">
          <Button type="button" variant="outline" onClick={onClose}>
            Cancel
          </Button>
          <Button
            type="submit"
            variant={approving ? 'default' : 'destructive'}
            disabled={review.isPending || requests.length === 0 || (approving && lapsed.length > 0)}
          >
            {review.isPending ? 'Submitting…' : `${approving ? 'Approve' : 'Reject'} ${count}`}
          </Button>
        </div>
      </form>
    </Dialog>
  )
}
