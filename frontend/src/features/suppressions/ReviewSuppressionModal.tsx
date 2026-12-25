import { ReferenceLinks } from '@/components/ReferenceLinks'
import { useEffect, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Textarea } from '@/components/ui/textarea'
import { GATE_NOTE, RuleStatusChips, UNMATCHED_NOTE, VexKindChip } from '@/features/suppressions/SuppressionTaxonomy'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { formatDateTime, toLocalDateTimeInputValue, toNumber } from '@/lib/format'
import { Requester, UNVERIFIED_NOTE } from './Requester'

type SuppressionResponse = components['schemas']['SuppressionResponse']
type SuppressionReviewDecision = components['schemas']['SuppressionReviewDecision']

interface ReviewSuppressionModalProps {
  suppression: SuppressionResponse | null
  initialDecision: SuppressionReviewDecision
  onClose: () => void
}

export function ReviewSuppressionModal({
  suppression,
  initialDecision,
  onClose,
}: ReviewSuppressionModalProps) {
  const queryClient = useQueryClient()

  const [decision, setDecision] = useState<SuppressionReviewDecision>(initialDecision)
  const [comment, setComment] = useState('')
  const [expiresAt, setExpiresAt] = useState('')
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  useEffect(() => {
    if (!suppression) return
    setDecision(initialDecision)
    setComment('')
    setExpiresAt(toLocalDateTimeInputValue(suppression.expiresAt))
    setErrorMsg(null)
  }, [initialDecision, suppression])

  const reviewMutation = useMutation({
    mutationFn: async (expiryIso: string | null) => {
      if (!suppression) throw new Error('No suppression selected')
      const { data, error } = await apiClient.POST('/api/v1/suppressions/{id}/review', {
        params: { path: { id: suppression.id } },
        body: {
          decision,
          comment: comment.trim() || null,
          expiresAt: decision === 'Approve' ? expiryIso : null,
        },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to submit review'))
      }
      return data
    },
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['suppressions'] })
      void queryClient.invalidateQueries({ queryKey: ['audit-logs'] })
      onClose()
    },
    onError: (err) => {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to submit review')
    },
  })

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault()

    if (decision === 'Reject' && !comment.trim()) {
      setErrorMsg('A review comment is required when rejecting a suppression request.')
      return
    }

    let expiryIso: string | null = null
    if (decision === 'Approve') {
      if (!expiresAt) {
        setErrorMsg('Expiration date is required when approving.')
        return
      }
      const parsed = new Date(expiresAt)
      if (Number.isNaN(parsed.getTime()) || parsed.getTime() <= Date.now()) {
        setErrorMsg('Expiration date must be in the future.')
        return
      }
      expiryIso = parsed.toISOString()
    }

    setErrorMsg(null)
    reviewMutation.mutate(expiryIso)
  }

  return (
    <Dialog
      open={Boolean(suppression)}
      onClose={onClose}
      title={decision === 'Approve' ? 'Approve Suppression Request' : 'Reject Suppression Request'}
      description="Your review decision and comment will be recorded in the audit log."
    >
      {suppression && (
        <form className="space-y-4" onSubmit={handleSubmit}>
          <div className="space-y-1.5 rounded-md border bg-muted/40 p-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-mono font-semibold">{suppression.targetType === 'Package' ? suppression.targetValue : <ReferenceLinks id={suppression.targetValue} license={suppression.targetType === 'License'} />}</span>
              <Badge variant="outline">{suppression.projectSlug ?? 'Global'}</Badge>
            </div>
            <p className="text-muted-foreground">
              Requested by <Requester request={suppression} /> •{' '}
              {suppression.targetType} • {suppression.reasonType}{' '}
              <VexKindChip vexKind={suppression.vexKind} />
            </p>
            <RuleStatusChips suppression={suppression} />
            <p className="pt-1 text-foreground">{suppression.justification}</p>
            <p className="text-muted-foreground">
              Requested expiry: {formatDateTime(suppression.expiresAt)}
            </p>
            {suppression.requestedFromBranch != null && <p className="text-muted-foreground">{UNVERIFIED_NOTE}</p>}
          </div>

          {decision === 'Approve' && suppression.evaluation?.overridesPolicyGate && (
            <div role="alert" className="rounded-md border border-red-200 bg-red-50 p-3 text-xs text-red-900">
              <p className="font-semibold">
                Approving this overrides the policy gate for {toNumber(suppression.evaluation.gateFindings)}{' '}
                {toNumber(suppression.evaluation.gateFindings) === 1 ? 'finding' : 'findings'}.
              </p>
              <p className="mt-0.5">{GATE_NOTE}</p>
            </div>
          )}
          {decision === 'Approve' && suppression.evaluation?.match === 'Unmatched' && (
            <div className="rounded-md border border-amber-200 bg-amber-50 p-3 text-xs text-amber-900">
              <p className="font-semibold">This request matches no finding right now.</p>
              <p className="mt-0.5">{UNMATCHED_NOTE}</p>
            </div>
          )}

          <div className="flex gap-2">
            <Button
              type="button"
              variant={decision === 'Approve' ? 'default' : 'outline'}
              className="flex-1"
              onClick={() => {
                setDecision('Approve')
                setErrorMsg(null)
              }}
            >
              Approve
            </Button>
            <Button
              type="button"
              variant={decision === 'Reject' ? 'destructive' : 'outline'}
              className="flex-1"
              onClick={() => {
                setDecision('Reject')
                setErrorMsg(null)
              }}
            >
              Reject
            </Button>
          </div>

          {decision === 'Approve' && (
            <div className="space-y-1.5">
              <label htmlFor="rev-expires" className="text-sm font-medium">
                Approved Expiration Date *
              </label>
              <Input
                id="rev-expires"
                type="datetime-local"
                required
                value={expiresAt}
                onChange={(e) => setExpiresAt(e.target.value)}
              />
            </div>
          )}

          <div className="space-y-1.5">
            <label htmlFor="rev-comment" className="text-sm font-medium">
              Review Comment {decision === 'Reject' ? '*' : '(optional)'}
            </label>
            <Textarea
              id="rev-comment"
              required={decision === 'Reject'}
              value={comment}
              onChange={(e) => setComment(e.target.value)}
              placeholder={
                decision === 'Reject'
                  ? 'Explain why this suppression request is being rejected…'
                  : 'Optional note recorded in audit log…'
              }
            />
          </div>

          {errorMsg && (
            <div className="rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive">
              {errorMsg}
            </div>
          )}

          <div className="flex justify-end gap-2 pt-2">
            <Button type="button" variant="outline" onClick={onClose}>
              Cancel
            </Button>
            <Button
              type="submit"
              variant={decision === 'Reject' ? 'destructive' : 'default'}
              disabled={reviewMutation.isPending}
            >
              {reviewMutation.isPending
                ? 'Submitting…'
                : decision === 'Approve'
                  ? 'Confirm Approval'
                  : 'Confirm Rejection'}
            </Button>
          </div>
        </form>
      )}
    </Dialog>
  )
}
