import { SlaIndicator } from '@/features/sla/SlaIndicator'
import { FindingDrawer } from './FindingDrawer'
import { ProjectFindingsComponentTree } from './ProjectFindingsComponentTree'
import { ReachabilityBadge, ReachabilityFilterSelect } from './Reachability'
import { ScopeBadges, ScopeFilterSelect, UnconfirmedBadge } from '@/features/assessment/Assessment'
import { ComponentMultiSelect, FindingComponentChips } from '@/features/projects/ComponentPrimitives'
import { ReferenceLinks } from '@/components/ReferenceLinks'
import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Flame, FolderTree, List, Search, ShieldOff, Ticket } from 'lucide-react'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { RequestSuppressionModal } from '@/features/suppressions/RequestSuppressionModal'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import {
  findingStatusBadgeClass,
  formatDateShort,
  formatEpss,
  severityBadgeClass,
  toNumber,
} from '@/lib/format'
import { useRouter } from '@/lib/router'

type FindingListItem = components['schemas']['FindingListItem']
type FindingSeverity = components['schemas']['FindingSeverity']
type FindingStatus = components['schemas']['FindingStatus']
type FindingType = components['schemas']['FindingType']
type NonProductionFilter = 'include' | 'exclude' | 'only'

const PAGE_SIZE = 25

export function ProjectFindingsTable({
  projectId,
  slaIncludesNonProduction = false,
  componentId,
}: {
  projectId: string
  slaIncludesNonProduction?: boolean
  /** Shows only this component's findings, without the component filter and tree. */
  componentId?: string
}) {
  const queryClient = useQueryClient()
  const { pathname, search, navigate } = useRouter()
  const urlView = new URLSearchParams(search).get('view') === 'tree' ? 'tree' : 'list'
  const [viewMode, setViewMode] = useState<'list' | 'tree'>(componentId ? 'list' : urlView)
  const [selectedComponentIds, setSelectedComponentIds] = useState<string[]>([])
  const [nonProduction, setNonProduction] = useState<NonProductionFilter>('include')
  const [severity, setSeverity] = useState<FindingSeverity | ''>('')
  const [status, setStatus] = useState<FindingStatus | ''>('Open')
  const [type, setType] = useState<FindingType | ''>('')
  const [kevOnly, setKevOnly] = useState(false)
  const [reachability, setReachability] = useState('')
  const [scope, setScope] = useState('')
  const [unconfirmedOnly, setUnconfirmedOnly] = useState(false)
  const [searchInput, setSearchInput] = useState('')
  const [submittedSearch, setSubmittedSearch] = useState('')
  const [page, setPage] = useState(1)
  const [detail, setDetail] = useState<FindingListItem | null>(null)
  const [requestingFinding, setRequestingFinding] = useState<FindingListItem | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [actionError, setActionError] = useState<string | null>(null)

  const createWorkItemMutation = useMutation({
    mutationFn: async (findingId: string) => {
      const { data, error } = await apiClient.POST('/api/v1/findings/{findingId}/work-item', {
        params: { path: { findingId } },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to create Azure DevOps work item'))
      }
      return data
    },
    onSuccess: (res) => {
      setActionError(null)
      setNotice(
        res.alreadyExisted
          ? `Work item #${res.workItemId} is already linked to this finding.`
          : `Created Azure DevOps work item #${res.workItemId}.`,
      )
      void queryClient.invalidateQueries({ queryKey: ['projects', projectId, 'findings'] })
    },
    onError: (err) => {
      setActionError(
        err instanceof Error ? err.message : 'Failed to create Azure DevOps work item',
      )
    },
  })

  const switchView = (next: 'list' | 'tree') => {
    setViewMode(next)
    const params = new URLSearchParams(search)
    params.set('view', next)
    const qs = params.toString()
    navigate(qs ? `${pathname}?${qs}` : pathname, { replace: true })
  }

  const componentIdParam =
    componentId ?? (selectedComponentIds.length > 0 ? selectedComponentIds.join(',') : undefined)

  const findingsQuery = useQuery({
    queryKey: [
      'projects',
      projectId,
      'findings',
      {
        severity,
        status,
        type,
        kevOnly,
        reachability,
        scope,
        unconfirmedOnly,
        componentId: componentIdParam,
        nonProduction,
        search: submittedSearch,
        page,
        pageSize: PAGE_SIZE,
      },
    ],
    enabled: viewMode === 'list',
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/projects/{id}/findings', {
        params: {
          path: { id: projectId },
          query: {
            severity: severity || undefined,
            status: status || undefined,
            type: type || undefined,
            isKev: kevOnly ? true : undefined,
            reachability: reachability || undefined,
            scope: scope || undefined,
            unconfirmed: unconfirmedOnly ? true : undefined,
            componentId: componentIdParam,
            nonProduction: nonProduction === 'include' ? undefined : nonProduction,
            search: submittedSearch || undefined,
            page,
            pageSize: PAGE_SIZE,
          },
        },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load findings'))
      }
      return data
    },
  })

  const items = findingsQuery.data?.items ?? []
  const totalCount = toNumber(findingsQuery.data?.totalCount)
  const totalPages = Math.max(1, Math.ceil(totalCount / PAGE_SIZE))

  return (
    <Card>
      <CardHeader className="space-y-4">
        <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <CardTitle>Findings</CardTitle>
            <CardDescription>
              Vulnerability and license findings deduplicated across scans (sorted by severity).
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {!componentId && (
              <div className="inline-flex rounded-md border bg-muted/30 p-0.5" role="group" aria-label="Findings view">
                <Button
                  type="button"
                  size="sm"
                  variant={viewMode === 'list' ? 'default' : 'ghost'}
                  className="h-7 gap-1.5 px-2.5 text-xs"
                  aria-pressed={viewMode === 'list'}
                  onClick={() => switchView('list')}
                >
                  <List className="h-3.5 w-3.5" />
                  List
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant={viewMode === 'tree' ? 'default' : 'ghost'}
                  className="h-7 gap-1.5 px-2.5 text-xs"
                  aria-pressed={viewMode === 'tree'}
                  onClick={() => switchView('tree')}
                >
                  <FolderTree className="h-3.5 w-3.5" />
                  By component
                </Button>
              </div>
            )}
            {viewMode === 'list' && <Badge variant="secondary">{totalCount} matching</Badge>}
          </div>
        </div>

        <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-7">
          <form
            className="relative flex gap-2 sm:col-span-2"
            onSubmit={(e) => {
              e.preventDefault()
              setSubmittedSearch(searchInput.trim())
              setPage(1)
            }}
          >
            <div className="relative flex-1">
              <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
              <Input
                value={searchInput}
                onChange={(e) => setSearchInput(e.target.value)}
                placeholder="CVE, SPDX ID, or package…"
                className="pl-8"
              />
            </div>
            <Button type="submit" variant="secondary">
              Go
            </Button>
          </form>

          <Select
            aria-label="Filter by severity"
            value={severity}
            onChange={(e) => {
              setSeverity(e.target.value as FindingSeverity | '')
              setPage(1)
            }}
          >
            <option value="">All severities</option>
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
            <option value="Unknown">Unknown</option>
          </Select>

          <Select
            aria-label="Filter by status"
            value={status}
            onChange={(e) => {
              setStatus(e.target.value as FindingStatus | '')
              setPage(1)
            }}
          >
            <option value="">All statuses</option>
            <option value="Open">Open</option>
            <option value="Suppressed">Suppressed</option>
            <option value="Resolved">Resolved</option>
          </Select>

          <Select
            aria-label="Filter by type"
            value={type}
            onChange={(e) => {
              setType(e.target.value as FindingType | '')
              setPage(1)
            }}
          >
            <option value="">All types</option>
            <option value="Vulnerability">Vulnerability</option>
            <option value="License">License</option>
          </Select>

          {!componentId && (
            <ComponentMultiSelect
              projectId={projectId}
              selectedIds={selectedComponentIds}
              onChange={(ids) => {
                setSelectedComponentIds(ids)
                setPage(1)
              }}
            />
          )}

          <Select
            aria-label="Filter non-production findings"
            value={nonProduction}
            onChange={(e) => {
              setNonProduction(e.target.value as NonProductionFilter)
              setPage(1)
            }}
          >
            <option value="include">Non-prod: Include</option>
            <option value="exclude">Non-prod: Exclude</option>
            <option value="only">Non-prod: Only</option>
          </Select>

          <ReachabilityFilterSelect
            value={reachability}
            onChange={(value) => {
              setReachability(value)
              setPage(1)
            }}
          />

          <ScopeFilterSelect
            value={scope}
            onChange={(value) => {
              setScope(value)
              setPage(1)
            }}
          />

          <label className="flex h-9 cursor-pointer items-center gap-2 rounded-md border border-input bg-background px-3 text-sm">
            <input
              type="checkbox"
              checked={unconfirmedOnly}
              onChange={(e) => {
                setUnconfirmedOnly(e.target.checked)
                setPage(1)
              }}
              className="h-3.5 w-3.5 rounded border-input"
            />
            <span className="font-medium">Unconfirmed</span>
          </label>

          <label className="flex h-9 cursor-pointer items-center gap-2 rounded-md border border-input bg-background px-3 text-sm">
            <input
              type="checkbox"
              checked={kevOnly}
              onChange={(e) => {
                setKevOnly(e.target.checked)
                setPage(1)
              }}
              className="h-4 w-4 rounded border-input"
            />
            <span className="truncate text-xs font-medium">CISA KEV only</span>
          </label>
        </div>

        {notice && (
          <div className="flex items-center justify-between rounded-md border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-800">
            <span>{notice}</span>
            <Button variant="ghost" size="sm" onClick={() => setNotice(null)}>
              Dismiss
            </Button>
          </div>
        )}

        {actionError && (
          <div className="flex items-center justify-between rounded-md border border-destructive/30 bg-destructive/5 px-3 py-2 text-xs text-destructive">
            <span>{actionError}</span>
            <Button variant="ghost" size="sm" onClick={() => setActionError(null)}>
              Dismiss
            </Button>
          </div>
        )}
      </CardHeader>

      <CardContent>
        {viewMode === 'tree' ? (
          <ProjectFindingsComponentTree
            projectId={projectId}
            filters={{
              severity,
              status,
              type,
              kevOnly,
              reachability,
              scope,
              unconfirmedOnly,
              nonProduction,
              search: submittedSearch,
            }}
            selectedComponentIds={selectedComponentIds}
            ticketPending={createWorkItemMutation.isPending}
            onDetail={(f) => setDetail(f)}
            onCreateWorkItem={(id) => createWorkItemMutation.mutate(id)}
            onRequestSuppression={(f) => setRequestingFinding(f)}
          />
        ) : findingsQuery.isPending ? (
          <p className="py-10 text-center text-sm text-muted-foreground">Loading findings…</p>
        ) : findingsQuery.isError ? (
          <div className="rounded-md border border-destructive/30 bg-destructive/5 p-4 text-sm text-destructive">
            {findingsQuery.error instanceof Error
              ? findingsQuery.error.message
              : 'Failed to load findings'}
          </div>
        ) : items.length === 0 ? (
          <p className="py-10 text-center text-sm text-muted-foreground">
            No findings match the selected filters.
          </p>
        ) : (
          <>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Severity</TableHead>
                  <TableHead>Finding</TableHead>
                  <TableHead>Package</TableHead>
                  <TableHead>Components</TableHead>
                  <TableHead>Fix / Risk</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Last Seen</TableHead>
                  <TableHead className="text-right">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {items.map((f) => (
                  <TableRow key={f.id}>
                    <TableCell>
                      <div className="flex items-center gap-1.5">
                        <Badge variant="outline" className={severityBadgeClass(f.severity)}>
                          {f.severity}
                        </Badge>
                        {f.isKev && (
                          <Badge
                            variant="outline"
                            className="gap-1 border-red-300 bg-red-50 text-red-700"
                            title="CISA Known Exploited Vulnerability"
                          >
                            <Flame className="h-3 w-3" />
                            KEV
                          </Badge>
                        )}
                      </div>
                    </TableCell>

                    <TableCell>
                      <div className="space-y-0.5">
                        <p className="font-mono text-xs font-semibold"><ReferenceLinks id={f.externalId} license={f.type === 'License'} /></p>
                        <div className="flex items-center gap-2 text-xs text-muted-foreground">
                          {f.type}
                          <ReachabilityBadge reachability={f.reachability} isKev={f.isKev} />
                          <ScopeBadges scope={f.scope} isExcluded={f.isExcluded} />
                          <UnconfirmedBadge isUnconfirmed={f.isUnconfirmed} />
                          <button type="button" className="text-primary underline underline-offset-2"
                            aria-label={`Details for ${f.externalId} in ${f.packageName}`} onClick={() => setDetail(f)}>
                            Details
                          </button>
                        </div>
                      </div>
                    </TableCell>

                    <TableCell>
                      <div className="space-y-0.5">
                        <p className="font-mono text-xs font-medium">
                          {f.packageName}@{f.packageVersion}
                        </p>
                        <p className="text-xs uppercase text-muted-foreground">{f.ecosystem}</p>
                      </div>
                    </TableCell>

                    <TableCell>
                      <FindingComponentChips
                        components={f.components}
                        componentCount={toNumber(f.componentCount)}
                      />
                    </TableCell>

                    <TableCell>
                      <div className="space-y-0.5 text-xs">
                        <p>
                          Fix:{' '}
                          <span className="font-mono">
                            {f.fixedVersion ? f.fixedVersion : 'None'}
                          </span>
                        </p>
                        <p className="text-muted-foreground">EPSS: {formatEpss(f.epssScore)}</p>
                      </div>
                    </TableCell>

                    <TableCell>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <Badge variant="outline" className={findingStatusBadgeClass(f.status)}>
                          {f.status}
                        </Badge>
                        {f.workItemId && (
                          <Badge
                            variant="outline"
                            className="gap-1 border-blue-200 bg-blue-50 font-mono text-blue-700"
                          >
                            <Ticket className="h-3 w-3" />#{f.workItemId}
                          </Badge>
                        )}
                      </div>
                    </TableCell>

                    <TableCell className="text-xs text-muted-foreground">
                      <div>{formatDateShort(f.lastSeenAt)}</div>
                      <SlaIndicator sla={f.sla} />
                      <div className="text-[11px]">First: {formatDateShort(f.firstSeenAt)}</div>
                    </TableCell>

                    <TableCell className="text-right">
                      {f.status === 'Open' ? (
                        <div className="inline-flex flex-wrap items-center justify-end gap-1.5">
                          {!f.workItemId && (
                            <Button
                              variant="outline"
                              size="sm"
                              disabled={createWorkItemMutation.isPending}
                              onClick={() => createWorkItemMutation.mutate(f.id)}
                            >
                              <Ticket className="h-3.5 w-3.5" />
                              Create Work Item
                            </Button>
                          )}
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() => setRequestingFinding(f)}
                          >
                            <ShieldOff className="h-3.5 w-3.5" />
                            Request Suppression
                          </Button>
                        </div>
                      ) : (
                        <span className="text-xs text-muted-foreground">—</span>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>

            {totalPages > 1 && (
              <div className="mt-4 flex items-center justify-between border-t pt-4 text-xs text-muted-foreground">
                <span>
                  Page {page} of {totalPages} ({totalCount} total)
                </span>
                <div className="flex gap-2">
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={page <= 1}
                    onClick={() => setPage((p) => Math.max(1, p - 1))}
                  >
                    Previous
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={page >= totalPages}
                    onClick={() => setPage((p) => p + 1)}
                  >
                    Next
                  </Button>
                </div>
              </div>
            )}
          </>
        )}
      </CardContent>

      {detail && (
        <FindingDrawer
          finding={detail}
          slaIncludesNonProduction={slaIncludesNonProduction}
          ticketPending={createWorkItemMutation.isPending}
          onClose={() => setDetail(null)}
          onTicket={() => {
            setDetail(null)
            createWorkItemMutation.mutate(detail.id)
          }}
          onSuppress={() => {
            setDetail(null)
            setRequestingFinding(detail)
          }}
        />
      )}
      <RequestSuppressionModal
        finding={requestingFinding}
        onClose={() => setRequestingFinding(null)}
        onSubmitted={(msg) => setNotice(msg)}
      />
    </Card>
  )
}
