import { ReferenceLinks } from '@/components/ReferenceLinks'
import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import type { components } from '@/api/schema'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Textarea } from '@/components/ui/textarea'
import { useProject } from '@/features/projects/useProject'
import { ReasonSelect } from '@/features/suppressions/SuppressionTaxonomy'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { reviewersOf } from '@/lib/roles'
import { defaultFutureExpiryInputValue, tierLabel, toNumber } from '@/lib/format'

type FindingListItem = components['schemas']['FindingListItem']
type SuppressionReasonType = components['schemas']['SuppressionReasonType']
type SuppressionTargetType = components['schemas']['SuppressionTargetType']

/** What the rule would cover if approved. A rule hides every match in the project, not only the finding it was opened from. */
function RuleReach({ projectId, targetType, targetValue }: {
  projectId: string
  targetType: SuppressionTargetType
  targetValue: string
}) {
  const project = useProject(projectId)
  // Wait for typing to stop before counting.
  const [target, setTarget] = useState(targetValue)
  useEffect(() => {
    const timer = setTimeout(() => setTarget(targetValue), 300)
    return () => clearTimeout(timer)
  }, [targetValue])
  const preview = useQuery({
    queryKey: ['suppressions', 'preview', projectId, targetType, target.trim()],
    enabled: target.trim().length > 0,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/suppressions/preview', {
        params: { query: { projectId, targetType, targetValue: target.trim() } },
      })
      if (error || !data) throw new Error(extractErrorMessage(error, 'Could not count the findings this rule covers'))
      return data
    },
  })
  const matched = toNumber(preview.data?.matchedFindings)
  const gate = toNumber(preview.data?.gateFindings)
  return (
    <div className="space-y-1 rounded-md border p-3 text-xs" aria-live="polite">
      <p>
        <span className="text-muted-foreground">Applies to the whole project: </span>
        <strong>{project.data?.name ?? (project.isError ? 'name not available' : '…')}</strong>
        {project.data && ` · ${tierLabel(project.data.criticalityTier)}`}
      </p>
      {preview.isError ? (
        <p className="text-destructive">{preview.error.message}</p>
      ) : preview.data ? (
        matched === 0 ? (
          <p className="text-amber-800">No current finding matches this target, so the rule would have no effect now.</p>
        ) : (
          <p>
            Covers {matched} current finding{matched === 1 ? '' : 's'} if approved
            {gate > 0 && `, ${gate} of them Critical, High or KEV`}. New matching findings are covered too, until it expires.
          </p>
        )
      ) : (
        <p className="text-muted-foreground">Counting the findings it covers…</p>
      )}
    </div>
  )
}

interface RequestSuppressionModalProps {
  finding: FindingListItem | null
  onClose: () => void
  onSubmitted?: (message: string) => void
}

export function RequestSuppressionModal({
  finding,
  onClose,
  onSubmitted,
}: RequestSuppressionModalProps) {
  const auth = useAuth()
  const queryClient = useQueryClient()

  const [targetType, setTargetType] = useState<SuppressionTargetType>('Cve')
  const [targetValue, setTargetValue] = useState('')
  const [reasonType, setReasonType] = useState<SuppressionReasonType | ''>('')
  const [justification, setJustification] = useState('')
  const [expiresAt, setExpiresAt] = useState('')
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  useEffect(() => {
    if (!finding) return
    const defaultType: SuppressionTargetType = finding.type === 'License' ? 'License' : 'Cve'
    setTargetType(defaultType)
    setTargetValue(finding.externalId)
    setReasonType('')
    setJustification('')
    setExpiresAt(defaultFutureExpiryInputValue(30))
    setErrorMsg(null)
  }, [finding])

  const requestMutation = useMutation({
    mutationFn: async (expiryIso: string) => {
      if (!finding) throw new Error('No finding selected')
      if (!reasonType) throw new Error('Choose a reason.')
      const { data, error } = await apiClient.POST('/api/v1/suppressions/request', {
        body: {
          projectId: finding.projectId,
          targetType,
          targetValue: targetValue.trim(),
          reasonType,
          justification: justification.trim(),
          expiresAt: expiryIso,
        },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to submit suppression request'))
      }
      return data
    },
    onSuccess: (created) => {
      void queryClient.invalidateQueries({ queryKey: ['suppressions'] })
      void queryClient.invalidateQueries({ queryKey: ['audit-logs'] })
      onSubmitted?.(`Suppression request submitted for ${created.targetValue} (waiting for ${reviewersOf(created.targetType)}).`)
      onClose()
    },
    onError: (err) => {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to submit suppression request')
    },
  })

  const handleTargetTypeChange = (nextType: SuppressionTargetType) => {
    setTargetType(nextType)
    if (!finding) return
    if (nextType === 'Package') {
      setTargetValue(`${finding.packageName}@${finding.packageVersion}`)
    } else {
      setTargetValue(finding.externalId)
    }
  }

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    if (!targetValue.trim()) {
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
    const parsed = new Date(expiresAt)
    if (Number.isNaN(parsed.getTime()) || parsed.getTime() <= Date.now()) {
      setErrorMsg('Expiration date must be in the future.')
      return
    }
    setErrorMsg(null)
    requestMutation.mutate(parsed.toISOString())
  }

  return (
    <Dialog
      open={Boolean(finding)}
      onClose={onClose}
      title="Request Suppression"
      description={`Ask for a suppression until a date you choose. ${reviewersOf(targetType).replace(/^a/, 'A')} ${auth.isAdmin ? '' : 'other than you '}has to approve it.`}
    >
      {finding && (
        <form className="space-y-4" onSubmit={handleSubmit}>
          <div className="rounded-md border bg-muted/40 p-3 text-xs">
            <div className="font-mono font-semibold"><ReferenceLinks id={finding.externalId} license={finding.type === 'License'} /></div>
            <div className="mt-0.5 text-muted-foreground [overflow-wrap:anywhere]">
              {finding.ecosystem}: {finding.packageName}@{finding.packageVersion} ({finding.severity})
            </div>
          </div>

          {finding.isKev && (
            <p className="rounded-md border border-red-300 bg-red-50 p-3 text-xs text-red-800">
              <strong>Attackers are exploiting this vulnerability</strong> (CISA KEV). Suppress it only with evidence that this
              project cannot be reached through it.
            </p>
          )}

          <div className="grid gap-3 sm:grid-cols-3">
            <div className="space-y-1.5">
              <label htmlFor="req-target-type" className="text-sm font-medium">
                Target Type
              </label>
              <Select
                id="req-target-type"
                value={targetType}
                onChange={(e) => handleTargetTypeChange(e.target.value as SuppressionTargetType)}
              >
                <option value="Cve">CVE / GHSA</option>
                <option value="Package">Package</option>
                <option value="License">License</option>
              </Select>
            </div>

            <div className="space-y-1.5 sm:col-span-2">
              <label htmlFor="req-target-value" className="text-sm font-medium">
                Target Value *
              </label>
              <Input
                id="req-target-value"
                required
                value={targetValue}
                onChange={(e) => setTargetValue(e.target.value)}
              />
            </div>
          </div>

          <RuleReach projectId={finding.projectId} targetType={targetType} targetValue={targetValue} />

          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <label htmlFor="req-reason" className="text-sm font-medium">
                Reason *
              </label>
              <ReasonSelect id="req-reason" value={reasonType} onChange={setReasonType} />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="req-expires" className="text-sm font-medium">
                Expires At (Required) *
              </label>
              <Input
                id="req-expires"
                type="datetime-local"
                required
                value={expiresAt}
                onChange={(e) => setExpiresAt(e.target.value)}
              />
            </div>
          </div>

          <div className="space-y-1.5">
            <label htmlFor="req-justification" className="text-sm font-medium">
              Justification *
            </label>
            <Textarea
              id="req-justification"
              required
              value={justification}
              onChange={(e) => setJustification(e.target.value)}
              placeholder="Explain why this finding is not exploitable or how it is mitigated…"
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
            <Button type="submit" disabled={requestMutation.isPending}>
              {requestMutation.isPending ? 'Submitting…' : 'Submit Request'}
            </Button>
          </div>
        </form>
      )}
    </Dialog>
  )
}
