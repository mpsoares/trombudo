import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { licenseDecisionBadgeClass, tierBadgeClass, tierLabel, toNumber } from '@/lib/format'

export type PolicyDraft = {
  scope: string
  request: components['schemas']['SimulateLicensePolicyRequest']
}

export function PolicyPreviewDialog({ draft, onClose, onSaved }: {
  draft: PolicyDraft
  onClose: () => void
  onSaved: () => void
}) {
  const { scope, request } = draft
  const { policyId, projectId, spdxId, decision, remove } = request
  const [reason, setReason] = useState('')
  const trimmedReason = reason.trim()
  const reasonValid = trimmedReason.length >= 3 && trimmedReason.length <= 1000
  const queryClient = useQueryClient()
  const preview = useQuery({
    queryKey: ['license-policy-preview', request],
    retry: false,
    staleTime: 0,
    gcTime: 0,
    queryFn: async ({ signal }) => {
      const { data, error } = await apiClient.POST('/api/v1/license-policies/simulate', { body: request, signal })
      if (!data) throw new Error(extractErrorMessage(error, 'Could not preview policy impact.'))
      return data
    },
  })

  const save = useMutation({
    mutationFn: async () => {
      if (trimmedReason.length < 3 || trimmedReason.length > 1000) {
        throw new Error('Reason must be between 3 and 1,000 characters.')
      }
      if (remove && policyId) {
        const { error } = await apiClient.DELETE('/api/v1/license-policies/{id}', {
          params: { path: { id: policyId } },
          body: { reason: trimmedReason },
        })
        if (error) throw new Error(extractErrorMessage(error, 'Could not delete the policy.'))
        return
      }
      if (!decision) throw new Error('Choose a decision.')
      const { error } = policyId
        ? await apiClient.PUT('/api/v1/license-policies/{id}', {
            params: { path: { id: policyId } },
            body: { decision, reason: trimmedReason },
          })
        : await apiClient.POST('/api/v1/license-policies', {
            body: { projectId, spdxId, decision, reason: trimmedReason },
          })
      if (error) throw new Error(extractErrorMessage(error, 'Could not save the policy.'))
    },
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['license-policies'] })
      void queryClient.invalidateQueries({ queryKey: ['package-approvals'] })
      void queryClient.invalidateQueries({ queryKey: ['audit-logs'] })
      onSaved()
    },
  })

  const impact = preview.data
  const count = toNumber(impact?.affectedPackageVersions)
  const tierOne = impact?.projects.filter(p => p.criticalityTier === 'Tier1').length ?? 0
  const action = remove ? 'Delete policy' : policyId ? 'Save change' : 'Create policy'

  return (
    <Dialog
      open
      onClose={() => { if (!save.isPending) onClose() }}
      title={remove ? 'Preview policy removal' : 'Preview policy impact'}
      description={`${spdxId} · ${scope} · No changes saved`}
      className="max-h-[94dvh] max-w-2xl overflow-y-auto [overflow-wrap:anywhere] [&>div:last-child]:py-4"
    >
      <div className="space-y-3 text-sm">
        {preview.isFetching && <p role="status">Checking current dependencies and exceptions…</p>}
        {preview.isError && <p role="alert" className="text-destructive">{preview.error.message}</p>}
        {impact && !preview.isError && !preview.isFetching && (
          <>
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-muted-foreground">Effective rule</span>
              {impact.before ? <Badge variant="outline" className={licenseDecisionBadgeClass(impact.before)}>{impact.before}</Badge> : 'No rule'}
              <span>→</span>
              {impact.after ? <Badge variant="outline" className={licenseDecisionBadgeClass(impact.after)}>{impact.after}</Badge> : 'No rule'}
              {remove && impact.after && <span className="text-xs">(global fallback)</span>}
            </div>
            <div className="grid grid-cols-3 gap-3 rounded-lg border bg-muted/30 p-3">
              {[
                ['Package versions', count],
                ['Projects affected', impact.projects.length],
                ['Tier 1 projects', tierOne],
              ].map(([label, value]) => (
                <div key={label}>
                  <p className="text-xl font-semibold tabular-nums">{value}</p>
                  <p className="text-xs text-muted-foreground">{label}</p>
                </div>
              ))}
            </div>
            <div className="space-y-1">
              <p className="font-medium">
                {!count ? 'No effective change for exact matches in the current inventory.'
                  : impact.after === 'Denied' ? 'These dependencies would be denied by the portal policy.'
                  : impact.after === 'ReviewRequired' ? 'These dependencies would require review.'
                  : impact.after === 'Approved' ? 'These dependencies would be approved by the portal policy.'
                  : 'These dependencies would no longer have a portal rule.'}
              </p>
              <p className="text-xs text-muted-foreground">
                {impact.matchingUses} exact project–package matches · {impact.overriddenUses} covered by project rules · {impact.suppressedUses} suppressed
              </p>
            </div>
            {impact.projects.length > 0 && (
              <div className="max-h-[min(15rem,26dvh)] divide-y overflow-y-auto rounded-md border">
                {impact.projects.map(project => (
                  <details key={project.projectSlug} className="px-3 py-2">
                    <summary className="cursor-pointer">
                      <span className="font-medium">{project.projectSlug}</span>
                      <Badge variant="outline" className={`mx-2 ${tierBadgeClass(project.criticalityTier)}`}>
                        {tierLabel(project.criticalityTier)}
                      </Badge>
                      <span className="text-xs text-muted-foreground">{project.packages.length} package {project.packages.length === 1 ? 'version' : 'versions'}</span>
                    </summary>
                    <ul className="mt-2 space-y-1 pl-4 text-xs">
                      {project.packages.map(pkg => (
                        <li key={`${pkg.ecosystem}:${pkg.name}@${pkg.version}`}>
                          <code>{pkg.ecosystem}:{pkg.name}@{pkg.version}</code>
                          <span className="ml-2 text-muted-foreground">{pkg.isTransitive ? 'Transitive' : 'Direct'}</span>
                        </li>
                      ))}
                    </ul>
                  </details>
                ))}
              </div>
            )}
            {impact.relatedExpressions.length > 0 && (
              <details className="rounded border border-amber-400/50 p-2 text-xs">
                <summary className="cursor-pointer font-medium">Review separately · {impact.relatedExpressions.length} related license expressions excluded</summary>
                {impact.relatedExpressions.map(id => <code key={id} className="mt-1 block">{id}</code>)}
              </details>
            )}
            <p className="text-xs text-muted-foreground">
              Based on active projects’ current inventories. Each package version is counted once across projects.
              Local rules and future scans can change CI results.
            </p>
            <div className="space-y-1.5 border-t pt-3">
              <div className="flex items-center justify-between gap-2">
                <label htmlFor="policy-reason" className="text-sm font-medium">
                  Reason *
                </label>
                <span className="text-xs text-muted-foreground tabular-nums">
                  {trimmedReason.length}/1000
                </span>
              </div>
              <textarea
                id="policy-reason"
                rows={3}
                maxLength={1000}
                required
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                disabled={save.isPending}
                placeholder={
                  remove
                    ? 'Why is this license policy being removed? (min. 3 characters)'
                    : policyId
                      ? 'Why is this license decision being changed? (min. 3 characters)'
                      : 'Why is this license policy being added? (min. 3 characters)'
                }
                className="flex w-full rounded-md border border-input bg-background px-3 py-2 text-sm shadow-xs placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-50"
              />
              <p className="text-xs text-muted-foreground">
                Required (3–1,000 characters). Recorded in the audit log and Decision register.
              </p>
            </div>
          </>
        )}
        {save.isError && <p role="alert" className="text-destructive">{save.error.message}</p>}
        <div className="sticky -bottom-4 flex flex-wrap justify-end gap-2 border-t bg-card py-3 -mb-3">
          <Button variant="outline" onClick={onClose} disabled={save.isPending}>{policyId ? 'Cancel' : 'Back to edit'}</Button>
          {preview.isError
            ? <Button onClick={() => preview.refetch()} disabled={preview.isFetching}>Retry preview</Button>
            : <Button variant={remove ? 'destructive' : 'default'} disabled={!impact || preview.isFetching || save.isPending || !reasonValid}
                onClick={() => save.mutate()}>{save.isPending ? 'Saving…' : action}</Button>}
        </div>
      </div>
    </Dialog>
  )
}
