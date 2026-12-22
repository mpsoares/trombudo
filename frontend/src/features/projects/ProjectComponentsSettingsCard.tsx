import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Layers, ShieldCheck, SlidersHorizontal } from 'lucide-react'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import {
  ComponentClassificationBadge,
  classificationLabel,
  totalComponentOpenFindings,
  useProjectComponents,
  type ComponentClassification,
} from '@/features/projects/ComponentPrimitives'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { formatDateTime, toNumber } from '@/lib/format'

type ProjectDetailResponse = components['schemas']['ProjectDetailResponse']

export function ProjectComponentsSettingsCard({ project }: { project: ProjectDetailResponse }) {
  const auth = useAuth()
  const queryClient = useQueryClient()
  const canClassify = auth.isAdmin || auth.isAuditor

  const [statusFilter, setStatusFilter] = useState<'active' | 'removed' | 'all'>('active')
  const [solutionFilter, setSolutionFilter] = useState('')
  const [classFilter, setClassFilter] = useState<ComponentClassification | ''>('')
  const [selectedIds, setSelectedIds] = useState<string[]>([])

  // Bulk classification modal state
  const [classifyModalOpen, setClassifyModalOpen] = useState(false)
  const [targetClassification, setTargetClassification] = useState<ComponentClassification | 'clear'>('Test')
  const [reason, setReason] = useState('')
  const [notice, setNotice] = useState<string | null>(null)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  // SLA toggle confirmation modal state
  const [slaConfirmNext, setSlaConfirmNext] = useState<boolean | null>(null)

  const componentsQuery = useProjectComponents(project.id, statusFilter)
  const items = componentsQuery.data?.items ?? []
  const solutions = componentsQuery.data?.solutions ?? []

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

  const filteredItems = useMemo(() => {
    return items.filter((item) => {
      if (solutionFilter === '__none__' && item.solutionPaths.length > 0) return false
      if (solutionFilter && solutionFilter !== '__none__' && !item.solutionPaths.includes(solutionFilter)) {
        return false
      }
      if (classFilter && item.effective !== classFilter) return false
      return true
    })
  }, [items, solutionFilter, classFilter])

  const selectableItems = filteredItems.filter((c) => c.kind !== 'Unattributed')
  const selectedComponents = items.filter((c) => selectedIds.includes(c.id) && c.kind !== 'Unattributed')
  const selectedOpenFindings = selectedComponents.reduce(
    (sum, c) => sum + totalComponentOpenFindings(c.openFindings),
    0,
  )

  const classifyMutation = useMutation({
    mutationFn: async () => {
      const ids = selectedComponents.map((c) => c.id)
      const classification = targetClassification === 'clear' ? null : targetClassification
      const trimmedReason = reason.trim()
      const { data, error } = await apiClient.PUT('/api/v1/projects/{id}/components/classification', {
        params: { path: { id: project.id } },
        body: {
          componentIds: ids,
          classification,
          reason: trimmedReason || null,
        },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to update component classification'))
      }
      return data
    },
    onSuccess: (updated) => {
      setClassifyModalOpen(false)
      setSelectedIds([])
      setReason('')
      setErrorMsg(null)
      setNotice(`Updated classification for ${updated.length} component${updated.length === 1 ? '' : 's'}.`)
      void queryClient.invalidateQueries({ queryKey: ['projects', project.id, 'components'] })
      void queryClient.invalidateQueries({ queryKey: ['projects', project.id, 'findings'] })
      void queryClient.invalidateQueries({ queryKey: ['projects', project.id] })
      void queryClient.invalidateQueries({ queryKey: ['sla-metrics'] })
    },
    onError: (err) => {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to update classification')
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

  const toggleSelection = (id: string) => {
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]))
  }

  const allVisibleSelected =
    selectableItems.length > 0 && selectableItems.every((c) => selectedIds.includes(c.id))

  const toggleAllVisible = () => {
    if (allVisibleSelected) {
      const visibleSet = new Set(selectableItems.map((c) => c.id))
      setSelectedIds((prev) => prev.filter((id) => !visibleSet.has(id)))
    } else {
      setSelectedIds((prev) => Array.from(new Set([...prev, ...selectableItems.map((c) => c.id)])))
    }
  }

  const reasonRequired = targetClassification !== 'clear'
  const canConfirmClassify =
    selectedComponents.length > 0 &&
    !classifyMutation.isPending &&
    (!reasonRequired || reason.trim().length > 0)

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
      <Card>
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
          {!auth.isAdmin && (
            <p className="text-xs text-muted-foreground">
              Read-only. Only Admins can change this repository setting.
            </p>
          )}
        </CardContent>
      </Card>

      {/* Components table & bulk classification */}
      <Card>
        <CardHeader className="space-y-4">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
            <div>
              <CardTitle className="flex items-center gap-2 text-base">
                <Layers className="h-4 w-4 text-primary" />
                Components
              </CardTitle>
              <CardDescription>
                Manifests discovered by the Tromba CLI, their suggested classifications, and portal overrides.
                {!canClassify && ' Read-only for Developers.'}
              </CardDescription>
            </div>
            {canClassify && (
              <Button
                type="button"
                size="sm"
                disabled={selectedComponents.length === 0}
                onClick={() => {
                  setErrorMsg(null)
                  setClassifyModalOpen(true)
                }}
              >
                <SlidersHorizontal className="mr-1.5 h-4 w-4" />
                Set classification…
                {selectedComponents.length > 0 ? ` (${selectedComponents.length})` : ''}
              </Button>
            )}
          </div>

          <div className="grid gap-2 sm:grid-cols-3">
            <Select
              aria-label="Filter components by solution"
              value={solutionFilter}
              onChange={(e) => setSolutionFilter(e.target.value)}
            >
              <option value="">All solutions</option>
              {solutions.map((s) => (
                <option key={s.path} value={s.path}>
                  {s.path} ({toNumber(s.componentCount)})
                </option>
              ))}
              <option value="__none__">No solution</option>
            </Select>

            <Select
              aria-label="Filter components by classification"
              value={classFilter}
              onChange={(e) => setClassFilter(e.target.value as ComponentClassification | '')}
            >
              <option value="">All classifications</option>
              <option value="Production">Production</option>
              <option value="Test">Test</option>
              <option value="DevOnly">Dev-only</option>
            </Select>

            <Select
              aria-label="Filter components by status"
              value={statusFilter}
              onChange={(e) => {
                setStatusFilter(e.target.value as 'active' | 'removed' | 'all')
                setSelectedIds([])
              }}
            >
              <option value="active">Active components</option>
              <option value="removed">Removed components</option>
              <option value="all">All statuses</option>
            </Select>
          </div>
        </CardHeader>

        <CardContent>
          {componentsQuery.isPending ? (
            <p className="py-8 text-center text-sm text-muted-foreground">Loading components…</p>
          ) : componentsQuery.isError ? (
            <div className="rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive">
              {componentsQuery.error instanceof Error
                ? componentsQuery.error.message
                : 'Failed to load components'}
            </div>
          ) : filteredItems.length === 0 ? (
            <p className="py-8 text-center text-sm text-muted-foreground">
              No components match the selected filters.
            </p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  {canClassify && (
                    <TableHead className="w-8">
                      <input
                        type="checkbox"
                        aria-label="Select all visible components"
                        checked={allVisibleSelected}
                        disabled={selectableItems.length === 0}
                        onChange={toggleAllVisible}
                        className="h-3.5 w-3.5 rounded border-input"
                      />
                    </TableHead>
                  )}
                  <TableHead>Path</TableHead>
                  <TableHead>Solution(s)</TableHead>
                  <TableHead>Suggested</TableHead>
                  <TableHead>Override</TableHead>
                  <TableHead>Effective</TableHead>
                  <TableHead>Last Seen</TableHead>
                  <TableHead>Status</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {filteredItems.map((comp) => {
                  const isUnattributed = comp.kind === 'Unattributed'
                  const checked = !isUnattributed && selectedIds.includes(comp.id)
                  return (
                    <TableRow key={comp.id}>
                      {canClassify && (
                        <TableCell>
                          <input
                            type="checkbox"
                            aria-label={`Select ${comp.path || comp.name}`}
                            checked={checked}
                            disabled={isUnattributed}
                            title={isUnattributed ? 'Unattributed cannot be reclassified' : undefined}
                            onChange={() => toggleSelection(comp.id)}
                            className="h-3.5 w-3.5 rounded border-input"
                          />
                        </TableCell>
                      )}
                      <TableCell>
                        <p className="font-mono text-xs font-medium">{comp.path || comp.name}</p>
                        {comp.path && <p className="text-[11px] text-muted-foreground">{comp.name}</p>}
                      </TableCell>
                      <TableCell className="font-mono text-xs text-muted-foreground">
                        {comp.solutionPaths.length > 0
                          ? comp.solutionPaths.join(', ')
                          : comp.workspaceRoot ?? '—'}
                      </TableCell>
                      <TableCell>
                        <span title={comp.suggestedReason ?? undefined}>
                          <ComponentClassificationBadge classification={comp.suggested} />
                        </span>
                        {comp.suggestedReason && (
                          <p className="mt-0.5 text-[11px] text-muted-foreground">{comp.suggestedReason}</p>
                        )}
                      </TableCell>
                      <TableCell className="text-xs">
                        {comp.override ? (
                          <div className="space-y-0.5" title={comp.overrideReason ?? undefined}>
                            <ComponentClassificationBadge classification={comp.override} />
                            {comp.overriddenBy && (
                              <p className="text-[11px] text-muted-foreground">by {comp.overriddenBy}</p>
                            )}
                          </div>
                        ) : (
                          <span className="text-muted-foreground">—</span>
                        )}
                      </TableCell>
                      <TableCell>
                        <ComponentClassificationBadge
                          classification={comp.effective}
                          overridden={comp.override != null}
                        />
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground">
                        {formatDateTime(comp.lastSeenAt)}
                      </TableCell>
                      <TableCell>
                        <Badge variant={comp.status === 'Active' ? 'secondary' : 'outline'}>
                          {comp.status}
                        </Badge>
                      </TableCell>
                    </TableRow>
                  )
                })}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      {/* Bulk classification modal */}
      <Dialog
        open={classifyModalOpen}
        onClose={() => setClassifyModalOpen(false)}
        title="Set Component Classification"
        description={`Updating ${selectedComponents.length} selected component${selectedComponents.length === 1 ? '' : 's'}.`}
        className="max-w-lg"
      >
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault()
            if (!canConfirmClassify) return
            classifyMutation.mutate()
          }}
        >
          <div className="space-y-1.5">
            <label htmlFor="comp-target-class" className="text-sm font-medium">
              Classification
            </label>
            <Select
              id="comp-target-class"
              value={targetClassification}
              onChange={(e) => setTargetClassification(e.target.value as ComponentClassification | 'clear')}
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
              placeholder="Explain why this component classification is being overridden…"
            />
          </div>

          <div className="rounded-md border bg-muted/30 p-3 text-xs text-muted-foreground">
            <p className="font-medium text-foreground">
              {selectedOpenFindings} open finding{selectedOpenFindings === 1 ? '' : 's'} linked to the
              selected component{selectedComponents.length === 1 ? '' : 's'}.
            </p>
            <p className="mt-1">
              {project.slaIncludesNonProduction
                ? 'This repository counts test and dev-only components toward SLA, so reclassifying will not change SLA eligibility.'
                : targetClassification === 'Production'
                  ? 'Reclassifying to Production includes findings in SLA with a fresh clock starting now.'
                  : targetClassification === 'clear'
                    ? 'Clearing the override reverts to the CLI suggestion and recalculates SLA eligibility.'
                    : `Reclassifying to ${classificationLabel(targetClassification)} excludes findings used only by non-production components from SLA and health score.`}
            </p>
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <Button type="button" variant="outline" onClick={() => setClassifyModalOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" disabled={!canConfirmClassify}>
              {classifyMutation.isPending ? 'Saving…' : 'Confirm'}
            </Button>
          </div>
        </form>
      </Dialog>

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
