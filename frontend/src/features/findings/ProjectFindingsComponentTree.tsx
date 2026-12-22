import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { ChevronDown, ChevronRight, Flame, FolderTree, ShieldOff, Ticket } from 'lucide-react'
import type { components } from '@/api/schema'
import { ReferenceLinks } from '@/components/ReferenceLinks'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { ScopeBadges, UnconfirmedBadge } from '@/features/assessment/Assessment'
import {
  ComponentClassificationBadge,
  groupComponentsBySolution,
  totalComponentOpenFindings,
  useProjectComponents,
  type ProjectComponentItem,
} from '@/features/projects/ComponentPrimitives'
import { SlaIndicator } from '@/features/sla/SlaIndicator'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import {
  findingStatusBadgeClass,
  formatDateShort,
  formatEpss,
  severityBadgeClass,
  toNumber,
} from '@/lib/format'
import { ReachabilityBadge } from './Reachability'

type FindingListItem = components['schemas']['FindingListItem']
type FindingSeverity = components['schemas']['FindingSeverity']
type FindingStatus = components['schemas']['FindingStatus']
type FindingType = components['schemas']['FindingType']

const COMPONENT_PAGE_SIZE = 20

export interface TreeFindingFilters {
  severity: FindingSeverity | ''
  status: FindingStatus | ''
  type: FindingType | ''
  kevOnly: boolean
  reachability: string
  scope: string
  unconfirmedOnly: boolean
  nonProduction: 'include' | 'exclude' | 'only'
  search: string
}

function ComponentFindingsPanel({
  projectId,
  componentId,
  filters,
  ticketPending,
  onDetail,
  onCreateWorkItem,
  onRequestSuppression,
}: {
  projectId: string
  componentId: string
  filters: TreeFindingFilters
  ticketPending: boolean
  onDetail: (f: FindingListItem) => void
  onCreateWorkItem: (findingId: string) => void
  onRequestSuppression: (f: FindingListItem) => void
}) {
  const [page, setPage] = useState(1)

  const findingsQuery = useQuery({
    queryKey: [
      'projects',
      projectId,
      'findings',
      'by-component',
      componentId,
      { ...filters, page, pageSize: COMPONENT_PAGE_SIZE },
    ],
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/projects/{id}/findings', {
        params: {
          path: { id: projectId },
          query: {
            componentId,
            severity: filters.severity || undefined,
            status: filters.status || undefined,
            type: filters.type || undefined,
            isKev: filters.kevOnly ? true : undefined,
            reachability: filters.reachability || undefined,
            scope: filters.scope || undefined,
            unconfirmed: filters.unconfirmedOnly ? true : undefined,
            nonProduction: filters.nonProduction === 'include' ? undefined : filters.nonProduction,
            search: filters.search || undefined,
            page,
            pageSize: COMPONENT_PAGE_SIZE,
          },
        },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load component findings'))
      }
      return data
    },
  })

  if (findingsQuery.isPending) {
    return <p className="px-4 py-3 text-xs text-muted-foreground">Loading findings…</p>
  }

  if (findingsQuery.isError) {
    return (
      <div className="m-3 rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive">
        {findingsQuery.error instanceof Error ? findingsQuery.error.message : 'Failed to load findings'}
      </div>
    )
  }

  const items = findingsQuery.data?.items ?? []
  const totalCount = toNumber(findingsQuery.data?.totalCount)
  const totalPages = Math.max(1, Math.ceil(totalCount / COMPONENT_PAGE_SIZE))

  if (items.length === 0) {
    return <p className="px-4 py-3 text-xs text-muted-foreground">No findings match the current filters for this component.</p>
  }

  return (
    <div className="border-t bg-background/80 p-3">
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Severity</TableHead>
            <TableHead>Finding</TableHead>
            <TableHead>Package</TableHead>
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
                  <p className="font-mono text-xs font-semibold">
                    <ReferenceLinks id={f.externalId} license={f.type === 'License'} />
                  </p>
                  <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                    {f.type}
                    <ReachabilityBadge reachability={f.reachability} isKev={f.isKev} />
                    <ScopeBadges scope={f.scope} isExcluded={f.isExcluded} />
                    <UnconfirmedBadge isUnconfirmed={f.isUnconfirmed} />
                    <button
                      type="button"
                      className="text-primary underline underline-offset-2"
                      aria-label={`Details for ${f.externalId} in ${f.packageName}`}
                      onClick={() => onDetail(f)}
                    >
                      Details
                    </button>
                  </div>
                </div>
              </TableCell>
              <TableCell>
                <p className="font-mono text-xs font-medium">
                  {f.packageName}@{f.packageVersion}
                </p>
                <p className="text-xs uppercase text-muted-foreground">{f.ecosystem}</p>
              </TableCell>
              <TableCell className="text-xs">
                <p>
                  Fix: <span className="font-mono">{f.fixedVersion ? f.fixedVersion : 'None'}</span>
                </p>
                <p className="text-muted-foreground">EPSS: {formatEpss(f.epssScore)}</p>
              </TableCell>
              <TableCell>
                <div className="flex flex-wrap items-center gap-1.5">
                  <Badge variant="outline" className={findingStatusBadgeClass(f.status)}>
                    {f.status}
                  </Badge>
                  {f.workItemId && (
                    <Badge variant="outline" className="gap-1 border-blue-200 bg-blue-50 font-mono text-blue-700">
                      <Ticket className="h-3 w-3" />#{f.workItemId}
                    </Badge>
                  )}
                </div>
              </TableCell>
              <TableCell className="text-xs text-muted-foreground">
                <div>{formatDateShort(f.lastSeenAt)}</div>
                <SlaIndicator sla={f.sla} />
              </TableCell>
              <TableCell className="text-right">
                {f.status === 'Open' ? (
                  <div className="inline-flex flex-wrap items-center justify-end gap-1.5">
                    {!f.workItemId && (
                      <Button
                        variant="outline"
                        size="sm"
                        disabled={ticketPending}
                        onClick={() => onCreateWorkItem(f.id)}
                      >
                        <Ticket className="h-3.5 w-3.5" />
                        Work Item
                      </Button>
                    )}
                    <Button variant="outline" size="sm" onClick={() => onRequestSuppression(f)}>
                      <ShieldOff className="h-3.5 w-3.5" />
                      Suppress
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
        <div className="mt-3 flex items-center justify-between border-t pt-3 text-xs text-muted-foreground">
          <span>
            Page {page} of {totalPages} ({totalCount} total)
          </span>
          <div className="flex gap-2">
            <Button variant="outline" size="sm" disabled={page <= 1} onClick={() => setPage((p) => Math.max(1, p - 1))}>
              Previous
            </Button>
            <Button
              variant="outline"
              size="sm"
              disabled={page >= totalPages}
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
            >
              Next
            </Button>
          </div>
        </div>
      )}
    </div>
  )
}

function SeverityChips({ item }: { item: ProjectComponentItem }) {
  const crit = toNumber(item.openFindings.critical)
  const high = toNumber(item.openFindings.high)
  const med = toNumber(item.openFindings.medium)
  const low = toNumber(item.openFindings.low)
  const kev = toNumber(item.openFindings.kev)
  const total = totalComponentOpenFindings(item.openFindings)

  if (total === 0) {
    return <span className="text-xs text-muted-foreground">0 open</span>
  }

  return (
    <div className="flex flex-wrap items-center gap-1">
      {kev > 0 && (
        <Badge variant="outline" className="gap-0.5 border-red-300 bg-red-50 text-[11px] text-red-700">
          <Flame className="h-3 w-3" />
          {kev} KEV
        </Badge>
      )}
      {crit > 0 && (
        <Badge variant="outline" className={`text-[11px] ${severityBadgeClass('Critical')}`}>
          {crit} Crit
        </Badge>
      )}
      {high > 0 && (
        <Badge variant="outline" className={`text-[11px] ${severityBadgeClass('High')}`}>
          {high} High
        </Badge>
      )}
      {med > 0 && (
        <Badge variant="outline" className={`text-[11px] ${severityBadgeClass('Medium')}`}>
          {med} Med
        </Badge>
      )}
      {low > 0 && (
        <Badge variant="outline" className={`text-[11px] ${severityBadgeClass('Low')}`}>
          {low} Low
        </Badge>
      )}
    </div>
  )
}

export function ProjectFindingsComponentTree({
  projectId,
  filters,
  selectedComponentIds,
  ticketPending,
  onDetail,
  onCreateWorkItem,
  onRequestSuppression,
}: {
  projectId: string
  filters: TreeFindingFilters
  selectedComponentIds: string[]
  ticketPending: boolean
  onDetail: (f: FindingListItem) => void
  onCreateWorkItem: (findingId: string) => void
  onRequestSuppression: (f: FindingListItem) => void
}) {
  const componentsQuery = useProjectComponents(projectId, 'active')
  const [expandedSolutions, setExpandedSolutions] = useState<Set<string>>(() => new Set())
  const [expandedComponents, setExpandedComponents] = useState<Set<string>>(() => new Set())

  if (componentsQuery.isPending) {
    return <p className="py-10 text-center text-sm text-muted-foreground">Loading components…</p>
  }

  if (componentsQuery.isError) {
    return (
      <div className="rounded-md border border-destructive/30 bg-destructive/5 p-4 text-sm text-destructive">
        {componentsQuery.error instanceof Error
          ? componentsQuery.error.message
          : 'Failed to load components'}
      </div>
    )
  }

  const allItems = componentsQuery.data?.items ?? []
  if (allItems.length === 0) {
    return (
      <p className="py-10 text-center text-sm text-muted-foreground">
        This project has no component data yet. It appears after a scan with Tromba CLI 0.35.0 or later.
      </p>
    )
  }

  const filteredItems = allItems.filter((item) => {
    if (selectedComponentIds.length > 0 && !selectedComponentIds.includes(item.id)) {
      return false
    }
    if (filters.nonProduction === 'exclude' && item.effective !== 'Production') {
      return false
    }
    if (filters.nonProduction === 'only' && item.effective === 'Production') {
      return false
    }
    return true
  })

  const buckets = groupComponentsBySolution(filteredItems)

  if (buckets.length === 0) {
    return (
      <p className="py-10 text-center text-sm text-muted-foreground">
        No components match the selected filters.
      </p>
    )
  }

  const toggleSolution = (key: string) => {
    setExpandedSolutions((prev) => {
      const next = new Set(prev)
      if (next.has(key)) next.delete(key)
      else next.add(key)
      return next
    })
  }

  const toggleComponent = (key: string) => {
    setExpandedComponents((prev) => {
      const next = new Set(prev)
      if (next.has(key)) next.delete(key)
      else next.add(key)
      return next
    })
  }

  return (
    <div className="space-y-3">
      {buckets.map((bucket) => {
        const solOpen = expandedSolutions.has(bucket.key)
        const bucketOpenFindings = bucket.components.reduce(
          (sum, c) => sum + totalComponentOpenFindings(c.openFindings),
          0,
        )
        return (
          <div key={bucket.key} className="overflow-hidden rounded-lg border bg-card">
            <button
              type="button"
              aria-expanded={solOpen}
              onClick={() => toggleSolution(bucket.key)}
              className="flex w-full flex-wrap items-center justify-between gap-2 bg-muted/30 px-4 py-3 text-left hover:bg-muted/50"
            >
              <div className="flex min-w-0 items-center gap-2">
                {solOpen ? (
                  <ChevronDown className="h-4 w-4 shrink-0 text-muted-foreground" />
                ) : (
                  <ChevronRight className="h-4 w-4 shrink-0 text-muted-foreground" />
                )}
                <FolderTree className="h-4 w-4 shrink-0 text-primary" />
                <span className="truncate font-mono text-sm font-semibold">{bucket.label}</span>
                {bucket.hint && (
                  <span className="text-xs font-normal text-muted-foreground">· {bucket.hint}</span>
                )}
              </div>
              <div className="flex items-center gap-2 text-xs text-muted-foreground">
                <Badge variant="secondary">{bucket.components.length} component{bucket.components.length === 1 ? '' : 's'}</Badge>
                <span>{bucketOpenFindings} open</span>
              </div>
            </button>

            {solOpen && (
              <div className="divide-y border-t">
                {bucket.components.map((comp) => {
                  const compKey = `${bucket.key}::${comp.id}`
                  const compOpen = expandedComponents.has(compKey)
                  return (
                    <div key={compKey}>
                      <button
                        type="button"
                        aria-expanded={compOpen}
                        onClick={() => toggleComponent(compKey)}
                        className="flex w-full flex-wrap items-center justify-between gap-2 px-5 py-2.5 text-left hover:bg-muted/20"
                      >
                        <div className="flex min-w-0 items-center gap-2.5">
                          {compOpen ? (
                            <ChevronDown className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
                          ) : (
                            <ChevronRight className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
                          )}
                          <div className="min-w-0">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="text-xs font-semibold">{comp.name}</span>
                              <ComponentClassificationBadge
                                classification={comp.effective}
                                overridden={comp.override != null}
                              />
                            </div>
                            {comp.path && (
                              <p className="truncate font-mono text-[11px] text-muted-foreground">
                                {comp.path}
                              </p>
                            )}
                          </div>
                        </div>
                        <SeverityChips item={comp} />
                      </button>

                      {compOpen && (
                        <ComponentFindingsPanel
                          projectId={projectId}
                          componentId={comp.id}
                          filters={filters}
                          ticketPending={ticketPending}
                          onDetail={onDetail}
                          onCreateWorkItem={onCreateWorkItem}
                          onRequestSuppression={onRequestSuppression}
                        />
                      )}
                    </div>
                  )
                })}
              </div>
            )}
          </div>
        )
      })}
    </div>
  )
}
