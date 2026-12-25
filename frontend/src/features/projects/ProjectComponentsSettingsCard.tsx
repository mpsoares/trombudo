import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ShieldCheck } from 'lucide-react'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Dialog } from '@/components/ui/dialog'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { toNumber } from '@/lib/format'
import { Link } from '@/lib/router'

type ProjectDetailResponse = components['schemas']['ProjectDetailResponse']

export function ProjectComponentsSettingsCard({ project }: { project: ProjectDetailResponse }) {
  const auth = useAuth()
  const queryClient = useQueryClient()
  const [notice, setNotice] = useState<string | null>(null)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  // SLA toggle confirmation modal state
  const [slaConfirmNext, setSlaConfirmNext] = useState<boolean | null>(null)

  const nonProdOpenQuery = useQuery({
    queryKey: ['projects', project.id, 'findings', 'non-prod-open-count'],
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/projects/{id}/findings', {
        params: {
          path: { id: project.id },
          query: { status: 'Open', nonProduction: 'only', page: 1, pageSize: 1 },
        },
      })
      if (error || !data) {
        return 0
      }
      return toNumber(data.totalCount)
    },
  })

  const slaSettingMutation = useMutation({
    mutationFn: async (nextValue: boolean) => {
      const { data, error } = await apiClient.PUT('/api/v1/projects/{id}', {
        params: { path: { id: project.id } },
        body: {
          name: project.name,
          defaultBranch: project.defaultBranch,
          repositoryUrl: project.repositoryUrl ?? null,
          groupId: project.groupId ?? null,
          ownerTeam: project.ownerTeam ?? null,
          ownerEmail: project.ownerEmail ?? null,
          criticalityTier: project.criticalityTier,
          tags: project.tags,
          protectedBranches: project.protectedBranches ?? null,
          slaIncludesNonProduction: nextValue,
        },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to update SLA setting'))
      }
      return data
    },
    onSuccess: (updated) => {
      setSlaConfirmNext(null)
      setErrorMsg(null)
      setNotice(
        updated.slaIncludesNonProduction
          ? 'Test and dev-only findings now count toward SLA and health score (clocks start now).'
          : 'Test and dev-only findings are now excluded from SLA and health score.',
      )
      void queryClient.invalidateQueries({ queryKey: ['projects', project.id] })
      void queryClient.invalidateQueries({ queryKey: ['projects', project.id, 'findings'] })
      void queryClient.invalidateQueries({ queryKey: ['projects'] })
      void queryClient.invalidateQueries({ queryKey: ['sla-metrics'] })
    },
    onError: (err) => {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to update SLA setting')
    },
  })

  const nonProdOpenCount = nonProdOpenQuery.data ?? 0

  return (
    <div className="space-y-6">
      {notice && (
        <div className="flex items-center justify-between rounded-md border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-800">
          <span>{notice}</span>
          <Button variant="ghost" size="sm" onClick={() => setNotice(null)}>
            Dismiss
          </Button>
        </div>
      )}

      {errorMsg && (
        <div className="flex items-center justify-between rounded-md border border-destructive/30 bg-destructive/5 px-3 py-2 text-xs text-destructive">
          <span>{errorMsg}</span>
          <Button variant="ghost" size="sm" onClick={() => setErrorMsg(null)}>
            Dismiss
          </Button>
        </div>
      )}

      {/* SLA for test and dev-only components */}
      <Card data-tour="project.sla-setting">
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ShieldCheck className="h-4 w-4 text-primary" />
            SLA for test and dev-only components
          </CardTitle>
          <CardDescription>
            Off: findings used only by test or dev-only components are visible but have no SLA, KEV included.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border bg-muted/20 px-4 py-3">
            <label className="flex cursor-pointer items-center gap-2.5 text-sm font-medium">
              <input
                type="checkbox"
                checked={project.slaIncludesNonProduction}
                disabled={!auth.isAdmin || slaSettingMutation.isPending}
                onChange={(e) => setSlaConfirmNext(e.target.checked)}
                className="h-4 w-4 rounded border-input"
              />
              Count test and dev-only components toward SLA and health score
            </label>
            <Badge variant={project.slaIncludesNonProduction ? 'default' : 'secondary'}>
              {project.slaIncludesNonProduction ? 'Included' : 'Excluded (default)'}
            </Badge>
          </div>
          <p className="text-xs text-muted-foreground">
            See or change which components are test or dev-only in the{' '}
            <Link to={`/projects/${project.id}?tab=components`} className="font-medium text-primary underline">
              Components tab
            </Link>
            .
          </p>
          {!auth.isAdmin && (
            <p className="text-xs text-muted-foreground">
              Read-only. Only Admins can change this repository setting.
            </p>
          )}
        </CardContent>
      </Card>

      {/* Repository SLA setting confirmation modal */}
      <Dialog
        open={slaConfirmNext !== null}
        onClose={() => setSlaConfirmNext(null)}
        title={
          slaConfirmNext
            ? 'Include test & dev-only components in SLA?'
            : 'Exclude test & dev-only components from SLA?'
        }
        description={`Repository: ${project.name} (${project.slug})`}
        className="max-w-lg"
      >
        <div className="space-y-4 text-xs text-muted-foreground">
          <p className="text-sm text-foreground">
            {nonProdOpenCount} open non-production finding{nonProdOpenCount === 1 ? '' : 's'} will be
            affected.
          </p>
          <p>
            {slaConfirmNext
              ? 'Turning this on starts fresh SLA clocks now for open findings used only by test or dev-only components and includes them in SLA metrics and health scores.'
              : 'Turning this off marks findings used only by test or dev-only components as Excluded from SLA (KEV included) and removes them from SLA metrics and health scores.'}
          </p>
          <div className="flex justify-end gap-2 pt-2">
            <Button type="button" variant="outline" onClick={() => setSlaConfirmNext(null)}>
              Cancel
            </Button>
            <Button
              type="button"
              disabled={slaSettingMutation.isPending}
              onClick={() => {
                if (slaConfirmNext !== null) slaSettingMutation.mutate(slaConfirmNext)
              }}
            >
              {slaSettingMutation.isPending ? 'Saving…' : 'Confirm'}
            </Button>
          </div>
        </div>
      </Dialog>
    </div>
  )
}
