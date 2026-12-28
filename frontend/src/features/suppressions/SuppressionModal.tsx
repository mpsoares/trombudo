import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import type { components } from '@/api/schema'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Textarea } from '@/components/ui/textarea'
import { ReasonSelect } from '@/features/suppressions/SuppressionTaxonomy'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { reviewersOf } from '@/lib/roles'
import { defaultFutureExpiryInputValue, toLocalDateTimeInputValue } from '@/lib/format'

type SuppressionResponse = components['schemas']['SuppressionResponse']
type SuppressionTargetType = components['schemas']['SuppressionTargetType']
type SuppressionReasonType = components['schemas']['SuppressionReasonType']
type SuppressionStatus = components['schemas']['SuppressionStatus']

interface SuppressionModalProps {
  open: boolean
  editing: SuppressionResponse | null
  /** Only an Admin creates an approved rule. Everyone else requests one. */
  mode: 'create' | 'request'
  onClose: () => void
}

export function SuppressionModal({ open, editing, mode, onClose }: SuppressionModalProps) {
  const queryClient = useQueryClient()
  const requesting = !editing && mode === 'request'

  const [projectId, setProjectId] = useState('')
  const [targetType, setTargetType] = useState<SuppressionTargetType>('Cve')
  const [targetValue, setTargetValue] = useState('')
  const [reasonType, setReasonType] = useState<SuppressionReasonType | ''>('')
  const [justification, setJustification] = useState('')
  const [expiresAt, setExpiresAt] = useState('')
  const [status, setStatus] = useState<SuppressionStatus>('Approved')
  const [reviewComment, setReviewComment] = useState('')
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  useEffect(() => {
    if (!open) return
    setErrorMsg(null)
    if (editing) {
      setProjectId(editing.projectId ?? '')
      setTargetType(editing.targetType)
      setTargetValue(editing.targetValue)
      setReasonType(editing.reasonType)
      setJustification(editing.justification)
      setExpiresAt(toLocalDateTimeInputValue(editing.expiresAt))
      setStatus(editing.status)
      setReviewComment(editing.reviewComment ?? '')
    } else {
      setProjectId('')
      setTargetType('Cve')
      setTargetValue('')
      setReasonType('')
      setJustification('')
      setExpiresAt(defaultFutureExpiryInputValue(30))
      setStatus('Approved')
      setReviewComment('')
    }
  }, [editing, open])

  const projectsQuery = useQuery({
    queryKey: ['projects', 'selector'],
    enabled: open && !editing,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/projects', {
        params: { query: { page: 1, pageSize: 200 } },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load projects'))
      }
      return data.items
    },
  })

  const saveMutation = useMutation({
    mutationFn: async (expiryIso: string) => {
      if (!reasonType) throw new Error('Choose a reason.')
      if (editing) {
        const { data, error } = await apiClient.PUT('/api/v1/suppressions/{id}', {
          params: { path: { id: editing.id } },
          body: {
            reasonType,
            justification: justification.trim(),
            expiresAt: expiryIso,
            status,
            reviewComment: reviewComment.trim() || null,
          },
        })
        if (error || !data) {
          throw new Error(extractErrorMessage(error, 'Failed to update suppression'))
        }
        return data
      }

      const body = {
        projectId: projectId || null,
        targetType,
        targetValue: targetValue.trim(),
        reasonType,
        justification: justification.trim(),
        expiresAt: expiryIso,
      }
      const { data, error } = requesting
        ? await apiClient.POST('/api/v1/suppressions/request', { body })
        : await apiClient.POST('/api/v1/suppressions', { body })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, requesting ? 'Failed to request the suppression' : 'Failed to create suppression'))
      }
      return data
    },
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['suppressions'] })
      void queryClient.invalidateQueries({ queryKey: ['audit-logs'] })
      onClose()
    },
    onError: (err) => {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to save suppression')
    },
  })

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault()

    if (!editing && !targetValue.trim()) {
      setErrorMsg('Target value is required.')
      return
    }
    if (!reasonType) {
      setErrorMsg('Choose a reason.')
      return
    }
    if (!justification.trim()) {
      setErrorMsg('Justification is required.')
      return
    }
    if (!expiresAt) {
      setErrorMsg('Expiration date is required.')
      return
    }

    const parsedExpiry = new Date(expiresAt)
    if (Number.isNaN(parsedExpiry.getTime())) {
      setErrorMsg('Expiration date is invalid.')
      return
    }

    const requiresFuture = !editing || status === 'Approved' || status === 'Pending'
    if (requiresFuture && parsedExpiry.getTime() <= Date.now()) {
      setErrorMsg('Expiration date must be in the future.')
      return
    }

    setErrorMsg(null)
    saveMutation.mutate(parsedExpiry.toISOString())
  }

  return (
    <Dialog
      open={open}
      onClose={onClose}
      title={editing ? 'Edit Suppression' : requesting ? 'Request suppression' : 'Create Suppression'}
      description="All suppressions require an explicit expiration date and are logged in the audit trail."
    >
      <form className="space-y-4" onSubmit={handleSubmit}>
        {!editing ? (
          <>
            <div className="space-y-1.5">
              <label htmlFor="sup-scope" className="text-sm font-medium">
                Scope
              </label>
              <Select
                id="sup-scope"
                value={projectId}
                onChange={(e) => setProjectId(e.target.value)}
              >
                <option value="">Global (all projects)</option>
                {(projectsQuery.data ?? []).map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name} ({p.slug})
                  </option>
                ))}
              </Select>
            </div>

            <div className="grid gap-3 sm:grid-cols-3">
              <div className="space-y-1.5">
                <label htmlFor="sup-target-type" className="text-sm font-medium">
                  Target Type *
                </label>
                <Select
                  id="sup-target-type"
                  value={targetType}
                  onChange={(e) => setTargetType(e.target.value as SuppressionTargetType)}
                >
                  <option value="Cve">CVE / GHSA</option>
                  <option value="Package">Package</option>
                  <option value="License">License</option>
                </Select>
              </div>

              <div className="space-y-1.5 sm:col-span-2">
                <label htmlFor="sup-target-value" className="text-sm font-medium">
                  Target Value *
                </label>
                <Input
                  id="sup-target-value"
                  required
                  value={targetValue}
                  onChange={(e) => setTargetValue(e.target.value)}
                  placeholder="CVE-2025-12345, lodash@4.17.20, or GPL-3.0-only"
                />
              </div>
            </div>
            {requesting && (
              <p className="text-xs text-muted-foreground" aria-live="polite">
                {reviewersOf(targetType).replace(/^a/, 'A')} other than you has to approve it.
              </p>
            )}
          </>
        ) : (
          <div className="rounded-md border bg-muted/40 p-3 text-xs">
            <span className="font-semibold">{editing.targetType}:</span>{' '}
            <span className="font-mono">{editing.targetValue}</span>{' '}
            <span className="text-muted-foreground">({editing.projectSlug ?? 'Global'})</span>
          </div>
        )}

        <div className="grid gap-3 sm:grid-cols-2">
          <div className="space-y-1.5">
            <label htmlFor="sup-reason" className="text-sm font-medium">
              Reason *
            </label>
            <ReasonSelect id="sup-reason" value={reasonType} onChange={setReasonType} />
          </div>

          <div className="space-y-1.5">
            <label htmlFor="sup-expires" className="text-sm font-medium">
              Expires At (Required) *
            </label>
            <Input
              id="sup-expires"
              type="datetime-local"
              required
              value={expiresAt}
              onChange={(e) => setExpiresAt(e.target.value)}
            />
          </div>
        </div>

        <div className="space-y-1.5">
          <label htmlFor="sup-justification" className="text-sm font-medium">
            Justification *
          </label>
          <Textarea
            id="sup-justification"
            required
            value={justification}
            onChange={(e) => setJustification(e.target.value)}
            placeholder="Explain why this finding is suppressed and the remediation plan…"
          />
        </div>

        {editing && (
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <label htmlFor="sup-status" className="text-sm font-medium">
                Status
              </label>
              <Select
                id="sup-status"
                value={status}
                onChange={(e) => setStatus(e.target.value as SuppressionStatus)}
              >
                <option value="Approved">Approved</option>
                <option value="Pending">Pending</option>
                <option value="Rejected">Rejected</option>
                <option value="Expired">Expired</option>
              </Select>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="sup-review-comment" className="text-sm font-medium">
                Review Comment
              </label>
              <Input
                id="sup-review-comment"
                value={reviewComment}
                onChange={(e) => setReviewComment(e.target.value)}
                placeholder="Optional reviewer note"
              />
            </div>
          </div>
        )}

        {errorMsg && (
          <div className="rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive">
            {errorMsg}
          </div>
        )}

        <div className="flex justify-end gap-2 pt-2">
          <Button type="button" variant="outline" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" disabled={saveMutation.isPending}>
            {saveMutation.isPending ? 'Saving…' : editing ? 'Save Changes' : requesting ? 'Request suppression' : 'Create Suppression'}
          </Button>
        </div>
      </form>
    </Dialog>
  )
}
