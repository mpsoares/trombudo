import { FindingDrawer } from './FindingDrawer'
import { ReachabilityBadge, ReachabilityFilterSelect } from './Reachability'
import { ScopeBadges, ScopeFilterSelect, UnconfirmedBadge } from '@/features/assessment/Assessment'
import { ReferenceLinks } from '@/components/ReferenceLinks'
import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Clock,
  Download,
  Flame,
  Search,
  ShieldAlert,
  ShieldOff,
  Ticket,
  Wrench,
} from 'lucide-react'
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
  tierBadgeClass,
  tierLabel,
  toNumber,
} from '@/lib/format'
import { Link, useRouter } from '@/lib/router'

type GlobalFindingListItem = components['schemas']['GlobalFindingListItem']
type FindingListItem = components['schemas']['FindingListItem']
type FindingSeverity = components['schemas']['FindingSeverity']
type FindingStatus = components['schemas']['FindingStatus']
type FindingType = components['schemas']['FindingType']
type ProjectCriticalityTier = components['schemas']['ProjectCriticalityTier']

type PresetId = 'all-open' | 'kev' | 'overdue' | 'no-ticket' | 'fixable' | 'high-epss' | 'custom'

const PAGE_SIZE = 25

function csvCell(value: string | number | boolean | null | undefined): string {
  const s = value === null || value === undefined ? '' : String(value)
  if (s.includes('"') || s.includes(',') || s.includes('\n')) {
    return `"${s.replace(/"/g, '""')}"`
  }
  return s
}

function toModalFinding(item: GlobalFindingListItem): FindingListItem {
  return {
    id: item.id,
    projectId: item.projectId,
    packageId: item.packageId,
    ecosystem: item.ecosystem,
    packageName: item.packageName,
    packageVersion: item.packageVersion,
    type: item.type,
    externalId: item.externalId,
    severity: item.severity,
    fixedVersion: item.fixedVersion,
    epssScore: item.epssScore,
    isKev: item.isKev,
    status: item.status,
    firstSeenAt: item.firstSeenAt,
    lastSeenAt: item.lastSeenAt,
    slaDueAt: item.slaDueAt,
    workItemId: item.workItemId,
    reachability: item.reachability,
    scope: item.scope,
    isExcluded: item.isExcluded,
    isUnconfirmed: item.isUnconfirmed,
  }
}

export function GlobalFindingsPage() {
  const { search: urlSearch } = useRouter()
  const queryClient = useQueryClient()

  const [activePreset, setActivePreset] = useState<PresetId>('all-open')
  const [status, setStatus] = useState<FindingStatus | ''>('Open')
  const [severity, setSeverity] = useState<FindingSeverity | ''>('')
  const [type, setType] = useState<FindingType | ''>('')
  const [isKev, setIsKev] = useState(false)
  const [reachability, setReachability] = useState('')
  const [scope, setScope] = useState('')
  const [overdueSlaOnly, setOverdueSlaOnly] = useState(false)
  const [fixableOnly, setFixableOnly] = useState(false)
  const [workItemFilter, setWorkItemFilter] = useState<'all' | 'without' | 'with'>('all')
  const [minEpssInput, setMinEpssInput] = useState('')
  const [groupId, setGroupId] = useState('')
  const [tier, setTier] = useState<'' | ProjectCriticalityTier>('')
  const [teamInput, setTeamInput] = useState('')
  const [submittedTeam, setSubmittedTeam] = useState('')
  const [searchInput, setSearchInput] = useState('')
  const [submittedSearch, setSubmittedSearch] = useState('')
  const [page, setPage] = useState(1)

  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set())
  const [detail, setDetail] = useState<FindingListItem | null>(null)
  const [requestingFinding, setRequestingFinding] = useState<FindingListItem | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [actionError, setActionError] = useState<string | null>(null)
  const [isExporting, setIsExporting] = useState(false)

  // Hydrate initial filters from URL query string (e.g. from Executive Dashboard deep links)
  useEffect(() => {
    const params = new URLSearchParams(urlSearch)
    const preset = params.get('preset')
    const q = params.get('search')

    if (preset === 'kev') {
      applyPreset('kev')
    } else if (preset === 'overdue') {
      applyPreset('overdue')
    } else if (preset === 'fixable') {
      applyPreset('fixable')
    } else if (preset === 'no-ticket') {
      applyPreset('no-ticket')
    }

    if (q) {
      setSearchInput(q)
      setSubmittedSearch(q)
      setStatus('Open')
      setActivePreset('custom')
      setPage(1)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [urlSearch])

  function applyPreset(preset: Exclude<PresetId, 'custom'>) {
    setActivePreset(preset)
    setStatus('Open')
    setSeverity('')
    setType('')
    setIsKev(false)
    // A preset starts from a clean slate. A leftover reachability filter would keep hiding unreachable KEV findings
    // under a preset that is supposed to show them.
    setReachability('')
    setScope('')
    setOverdueSlaOnly(false)
    setFixableOnly(false)
    setWorkItemFilter('all')
    setMinEpssInput('')
    setPage(1)
    setSelectedIds(new Set())

    switch (preset) {
      case 'kev':
        setIsKev(true)
        break
      case 'overdue':
        setOverdueSlaOnly(true)
        break
      case 'no-ticket':
        setWorkItemFilter('without')
        break
      case 'fixable':
        setFixableOnly(true)
        break
      case 'high-epss':
        setMinEpssInput('0.5')
        break
      case 'all-open':
        break
    }
  }

  const groupsQuery = useQuery({
    queryKey: ['project-groups'],
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/project-groups')
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load groups'))
      }
      return data
    },
  })

  const parsedMinEpss = minEpssInput.trim() ? Number(minEpssInput.trim()) : undefined
  const validMinEpss =
    parsedMinEpss !== undefined && Number.isFinite(parsedMinEpss) && parsedMinEpss >= 0
      ? parsedMinEpss
      : undefined

  const hasWorkItemParam =
    workItemFilter === 'with' ? true : workItemFilter === 'without' ? false : undefined

  const findingsQuery = useQuery({
    queryKey: [
      'global-findings',
      {
        status,
        severity,
        type,
        isKev,
        reachability,
        scope,
        overdueSlaOnly,
        fixableOnly,
        hasWorkItemParam,
        validMinEpss,
        groupId,
        tier,
        team: submittedTeam,
        search: submittedSearch,
        page,
        pageSize: PAGE_SIZE,
      },
    ],
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/findings', {
        params: {
          query: {
            status: status || undefined,
            severity: severity || undefined,
            type: type || undefined,
            isKev: isKev ? true : undefined,
            reachability: reachability || undefined,
            scope: scope || undefined,
            overdueSlaOnly: overdueSlaOnly ? true : undefined,
            fixableOnly: fixableOnly ? true : undefined,
            hasWorkItem: hasWorkItemParam,
            minEpss: validMinEpss,
            groupId: groupId || undefined,
            tier: tier || undefined,
            team: submittedTeam || undefined,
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
          ? `Finding is already linked to work item #${res.workItemId}.`
          : `Created Azure DevOps work item #${res.workItemId}.`,
      )
      void queryClient.invalidateQueries({ queryKey: ['global-findings'] })
    },
    onError: (err) => {
      setNotice(null)
      setActionError(err instanceof Error ? err.message : 'Failed to create work item')
    },
  })

  const bulkCreateMutation = useMutation({
    mutationFn: async (findingIds: string[]) => {
      let created = 0
      let skipped = 0
      let failed = 0
      let lastError: string | null = null

      for (const findingId of findingIds) {
        const { data, error } = await apiClient.POST('/api/v1/findings/{findingId}/work-item', {
          params: { path: { findingId } },
        })
        if (error || !data) {
          failed++
          lastError = extractErrorMessage(error, 'Failed to create work item')
        } else if (!data.alreadyExisted) {
          created++
        } else {
          skipped++
        }
      }

      return { created, skipped, failed, lastError }
    },
    onSuccess: (summary) => {
      setSelectedIds(new Set())
      void queryClient.invalidateQueries({ queryKey: ['global-findings'] })
      if (summary.failed > 0 && summary.created === 0) {
        setNotice(null)
        setActionError(
          `Bulk work item creation failed for ${summary.failed} finding(s): ${summary.lastError ?? 'Check Azure DevOps integration settings.'}`,
        )
      } else {
        setActionError(
          summary.failed > 0 ? `${summary.failed} item(s) failed: ${summary.lastError}` : null,
        )
        setNotice(
          `Bulk action finished: ${summary.created} created, ${summary.skipped} already linked.`,
        )
      }
    },
  })

  async function handleExportCsv() {
    setIsExporting(true)
    setActionError(null)
    try {
      const { data, error } = await apiClient.GET('/api/v1/findings', {
        params: {
          query: {
            status: status || undefined,
            severity: severity || undefined,
            type: type || undefined,
            isKev: isKev ? true : undefined,
            reachability: reachability || undefined,
            scope: scope || undefined,
            overdueSlaOnly: overdueSlaOnly ? true : undefined,
            fixableOnly: fixableOnly ? true : undefined,
            hasWorkItem: hasWorkItemParam,
            minEpss: validMinEpss,
            groupId: groupId || undefined,
            tier: tier || undefined,
            team: submittedTeam || undefined,
            search: submittedSearch || undefined,
            page: 1,
            pageSize: 100,
          },
        },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Export failed'))
      }

      const headers = [
        'ProjectSlug',
        'ProjectName',
        'Tier',
        'Group',
        'OwnerTeam',
        'ExternalId',
        'Type',
        'Severity',
        'Status',
        'IsKev',
        'Reachability',
        'Scope',
        'Excluded',
        'Unconfirmed',
        'EpssScore',
        'Ecosystem',
        'Package',
        'Version',
        'FixedVersion',
        'OverdueSLA',
        'AgeDays',
        'WorkItemId',
        'FirstSeenAt',
      ]
      const lines = [
        headers.join(','),
        ...data.items.map((f) =>
          [
            f.projectSlug,
            f.projectName,
            f.projectCriticalityTier,
            f.projectGroupName ?? '',
            f.projectOwnerTeam ?? '',
            f.externalId,
            f.type,
            f.severity,
            f.status,
            f.isKev,
            f.reachability?.status ?? 'NotAnalysed',
            f.scope ?? 'Production',
            f.isExcluded,
            f.isUnconfirmed,
            f.epssScore ?? '',
            f.ecosystem,
            f.packageName,
            f.packageVersion,
            f.fixedVersion ?? '',
            f.isOverdueSla,
            toNumber(f.ageDays),
            f.workItemId ?? '',
            f.firstSeenAt,
          ]
            .map(csvCell)
            .join(','),
        ),
      ]
      const blob = new Blob([lines.join('\r\n')], { type: 'text/csv;charset=utf-8' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `tromba-findings-triage-${new Date().toISOString().slice(0, 10)}.csv`
      a.click()
      URL.revokeObjectURL(url)
      setNotice(`Exported ${data.items.length} findings to CSV.`)
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to export CSV')
    } finally {
      setIsExporting(false)
    }
  }

  const selectableOnPage = items.filter((f) => f.status === 'Open' && !f.workItemId)
  const allSelectableChecked =
    selectableOnPage.length > 0 && selectableOnPage.every((f) => selectedIds.has(f.id))

  function toggleAllOnPage() {
    if (allSelectableChecked) {
      setSelectedIds(new Set())
    } else {
      setSelectedIds(new Set(selectableOnPage.map((f) => f.id)))
    }
  }

  function toggleOne(id: string) {
    setSelectedIds((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  const presets: Array<{ id: Exclude<PresetId, 'custom'>; label: string }> = [
    { id: 'all-open', label: 'All Open' },
    { id: 'kev', label: 'KEV & Unpatched' },
    { id: 'overdue', label: 'Overdue SLA' },
    { id: 'no-ticket', label: 'No Ticket Yet' },
    { id: 'fixable', label: 'Fixable Upgrades' },
    { id: 'high-epss', label: 'High EPSS (≥50%)' },
  ]

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader className="space-y-4">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <CardTitle className="flex items-center gap-2">
                <ShieldAlert className="h-5 w-5 text-destructive" />
                Global Findings Triage Inbox
              </CardTitle>
              <CardDescription>
                Risk-prioritized findings across all active repositories (KEV → Severity → EPSS →
                Age).
              </CardDescription>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {selectedIds.size > 0 && (
                <Button
                  type="button"
                  size="sm"
                  disabled={bulkCreateMutation.isPending}
                  onClick={() => bulkCreateMutation.mutate(Array.from(selectedIds))}
                >
                  <Ticket className="mr-1.5 h-4 w-4" />
                  {bulkCreateMutation.isPending
                    ? 'Creating Tickets…'
                    : `Create ${selectedIds.size} Work Item${selectedIds.size === 1 ? '' : 's'}`}
                </Button>
              )}
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={isExporting || totalCount === 0}
                onClick={() => void handleExportCsv()}
              >
                <Download className="mr-1.5 h-4 w-4" />
                {isExporting ? 'Exporting…' : 'Export CSV'}
              </Button>
            </div>
          </div>

          {/* Saved Triage Presets */}
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="mr-1 text-xs font-semibold uppercase tracking-wider text-muted-foreground">
              Presets
            </span>
            {presets.map((p) => (
              <button
                key={p.id}
                type="button"
                onClick={() => applyPreset(p.id)}
                className={`rounded-full border px-3 py-1 text-xs font-medium transition-colors ${
                  activePreset === p.id
                    ? 'border-primary bg-primary text-primary-foreground'
                    : 'border-border bg-background text-muted-foreground hover:bg-accent hover:text-foreground'
                }`}
              >
                {p.label}
              </button>
            ))}
          </div>

          {/* Filter Form */}
          <form
            className="grid gap-2 sm:grid-cols-2 lg:grid-cols-6"
            onSubmit={(e) => {
              e.preventDefault()
              setSubmittedSearch(searchInput.trim())
              setSubmittedTeam(teamInput.trim())
              setActivePreset('custom')
              setPage(1)
            }}
          >
            <div className="relative lg:col-span-2">
              <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
              <Input
                value={searchInput}
                onChange={(e) => setSearchInput(e.target.value)}
                placeholder="Search CVE, package, or project…"
                className="pl-8"
              />
            </div>

            <ReachabilityFilterSelect
              value={reachability}
              onChange={(value) => {
                setReachability(value)
                setActivePreset('custom')
                setPage(1)
              }}
            />

            <ScopeFilterSelect
              value={scope}
              onChange={(value) => {
                setScope(value)
                setActivePreset('custom')
                setPage(1)
              }}
            />

            <Select
              aria-label="Filter by status"
              value={status}
              onChange={(e) => {
                setStatus(e.target.value as FindingStatus | '')
                setActivePreset('custom')
                setPage(1)
              }}
            >
              <option value="">All statuses</option>
              <option value="Open">Open</option>
              <option value="Suppressed">Suppressed</option>
              <option value="Resolved">Resolved</option>
            </Select>

            <Select
              aria-label="Filter by severity"
              value={severity}
              onChange={(e) => {
                setSeverity(e.target.value as FindingSeverity | '')
                setActivePreset('custom')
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
              aria-label="Filter by product group"
              value={groupId}
              onChange={(e) => {
                setGroupId(e.target.value)
                setPage(1)
              }}
            >
              <option value="">All groups</option>
              {(groupsQuery.data ?? []).map((g) => (
                <option key={g.id} value={g.id}>
                  {g.name}
                </option>
              ))}
            </Select>

            <Select
              aria-label="Filter by criticality tier"
              value={tier}
              onChange={(e) => {
                setTier(e.target.value as '' | ProjectCriticalityTier)
                setPage(1)
              }}
            >
              <option value="">All tiers</option>
              <option value="Tier1">Tier 1 · Critical</option>
              <option value="Tier2">Tier 2 · Prod</option>
              <option value="Tier3">Tier 3 · Internal</option>
              <option value="Experimental">Experimental</option>
            </Select>

            <Select
              aria-label="Filter by finding type"
              value={type}
              onChange={(e) => {
                setType(e.target.value as FindingType | '')
                setActivePreset('custom')
                setPage(1)
              }}
            >
              <option value="">All types</option>
              <option value="Vulnerability">Vulnerability</option>
              <option value="License">License</option>
            </Select>

            <Select
              aria-label="Filter by ticket status"
              value={workItemFilter}
              onChange={(e) => {
                setWorkItemFilter(e.target.value as 'all' | 'without' | 'with')
                setActivePreset('custom')
                setPage(1)
              }}
            >
              <option value="all">Any ticket state</option>
              <option value="without">No ticket yet</option>
              <option value="with">Has ticket</option>
            </Select>

            <Input
              value={teamInput}
              onChange={(e) => setTeamInput(e.target.value)}
              placeholder="Owner team…"
            />

            <Input
              type="number"
              min="0"
              max="1"
              step="0.05"
              value={minEpssInput}
              onChange={(e) => {
                setMinEpssInput(e.target.value)
                setActivePreset('custom')
                setPage(1)
              }}
              placeholder="Min EPSS (0-1)"
            />

            <div className="flex flex-wrap items-center gap-3 text-xs lg:col-span-2">
              <label className="inline-flex cursor-pointer items-center gap-1.5">
                <input
                  type="checkbox"
                  checked={isKev}
                  onChange={(e) => {
                    setIsKev(e.target.checked)
                    setActivePreset('custom')
                    setPage(1)
                  }}
                  className="h-3.5 w-3.5 accent-primary"
                />
                <span>KEV only</span>
              </label>
              <label className="inline-flex cursor-pointer items-center gap-1.5">
                <input
                  type="checkbox"
                  checked={overdueSlaOnly}
                  onChange={(e) => {
                    setOverdueSlaOnly(e.target.checked)
                    setActivePreset('custom')
                    setPage(1)
                  }}
                  className="h-3.5 w-3.5 accent-primary"
                />
                <span>Overdue SLA</span>
              </label>
              <label className="inline-flex cursor-pointer items-center gap-1.5">
                <input
                  type="checkbox"
                  checked={fixableOnly}
                  onChange={(e) => {
                    setFixableOnly(e.target.checked)
                    setActivePreset('custom')
                    setPage(1)
                  }}
                  className="h-3.5 w-3.5 accent-primary"
                />
                <span>Fixable</span>
              </label>
              <Button type="submit" size="sm" variant="secondary" className="ml-auto">
                Apply
              </Button>
            </div>
          </form>
        </CardHeader>

        <CardContent className="space-y-4">
          {notice && (
            <div className="rounded-md border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-800">
              {notice}
            </div>
          )}
          {actionError && (
            <div className="rounded-md border border-destructive/30 bg-destructive/5 px-3 py-2 text-xs text-destructive">
              {actionError}
            </div>
          )}

          {findingsQuery.isPending ? (
            <p className="py-10 text-center text-sm text-muted-foreground">
              Loading cross-project findings…
            </p>
          ) : findingsQuery.isError ? (
            <div className="rounded-md border border-destructive/30 bg-destructive/5 p-4 text-sm text-destructive">
              {findingsQuery.error instanceof Error
                ? findingsQuery.error.message
                : 'Failed to load findings'}
            </div>
          ) : items.length === 0 ? (
            <p className="py-12 text-center text-sm text-muted-foreground">
              No findings match the current triage filters.
            </p>
          ) : (
            <>
              <div className="text-xs text-muted-foreground">
                Showing {items.length} of {totalCount} matching finding
                {totalCount === 1 ? '' : 's'}
              </div>

              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead className="w-8">
                      <input
                        type="checkbox"
                        aria-label="Select all ticketless open findings on page"
                        checked={allSelectableChecked}
                        disabled={selectableOnPage.length === 0}
                        onChange={toggleAllOnPage}
                        className="h-3.5 w-3.5 accent-primary"
                      />
                    </TableHead>
                    <TableHead>Project</TableHead>
                    <TableHead>Advisory / Risk</TableHead>
                    <TableHead>Package & Fix</TableHead>
                    <TableHead>Severity / Status</TableHead>
                    <TableHead>SLA & Age</TableHead>
                    <TableHead className="text-right">Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {items.map((finding) => {
                    const canBulkTicket = finding.status === 'Open' && !finding.workItemId
                    const ageDays = toNumber(finding.ageDays)
                    return (
                      <TableRow key={finding.id}>
                        <TableCell>
                          <input
                            type="checkbox"
                            aria-label={`Select ${finding.externalId}`}
                            checked={selectedIds.has(finding.id)}
                            disabled={!canBulkTicket}
                            onChange={() => toggleOne(finding.id)}
                            className="h-3.5 w-3.5 accent-primary disabled:opacity-30"
                          />
                        </TableCell>

                        <TableCell className="text-xs">
                          <div className="space-y-0.5">
                            <Link
                              to={`/projects/${finding.projectId}`}
                              className="font-semibold text-foreground hover:underline"
                            >
                              {finding.projectName}
                            </Link>
                            <div className="flex flex-wrap items-center gap-1">
                              <Badge
                                variant="outline"
                                className={tierBadgeClass(finding.projectCriticalityTier)}
                              >
                                {tierLabel(finding.projectCriticalityTier)}
                              </Badge>
                              {finding.projectOwnerTeam && (
                                <span className="text-[11px] text-muted-foreground">
                                  {finding.projectOwnerTeam}
                                </span>
                              )}
                            </div>
                          </div>
                        </TableCell>

                        <TableCell>
                          <div className="space-y-0.5">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="font-mono text-xs font-semibold">
                                <ReferenceLinks id={finding.externalId} license={finding.type === 'License'} />
                              </span>
                              {finding.isKev && (
                                <Badge
                                  variant="outline"
                                  className="gap-0.5 border-red-300 bg-red-100 text-red-800"
                                >
                                  <Flame className="h-3 w-3" />
                                  KEV
                                </Badge>
                              )}
                              <ReachabilityBadge reachability={finding.reachability} isKev={finding.isKev} />
                              <ScopeBadges scope={finding.scope} isExcluded={finding.isExcluded} />
                              <UnconfirmedBadge isUnconfirmed={finding.isUnconfirmed} />
                            </div>
                            <div className="flex items-center gap-2 text-[11px] text-muted-foreground">
                              <span>{finding.type}</span>
                              <button type="button" className="text-primary underline underline-offset-2"
                                aria-label={`Details for ${finding.externalId} in ${finding.packageName}`}
                                onClick={() => setDetail(toModalFinding(finding))}>
                                Details
                              </button>
                              {finding.epssScore !== null && (
                                <span>EPSS {formatEpss(finding.epssScore)}</span>
                              )}
                            </div>
                          </div>
                        </TableCell>

                        <TableCell className="text-xs">
                          <div className="space-y-0.5">
                            <div className="flex flex-wrap items-center gap-1">
                              <Badge variant="secondary" className="text-[10px]">
                                {finding.ecosystem}
                              </Badge>
                              <span className="font-mono font-medium">{finding.packageName}</span>
                              <span className="font-mono text-muted-foreground">
                                @{finding.packageVersion}
                              </span>
                            </div>
                            {finding.fixedVersion ? (
                              <p className="inline-flex items-center gap-1 font-mono text-[11px] text-emerald-700">
                                <Wrench className="h-3 w-3" />
                                Fix → {finding.fixedVersion}
                              </p>
                            ) : (
                              <p className="text-[11px] text-muted-foreground">No fixed version</p>
                            )}
                          </div>
                        </TableCell>

                        <TableCell>
                          <div className="flex flex-wrap gap-1">
                            <Badge variant="outline" className={severityBadgeClass(finding.severity)}>
                              {finding.severity}
                            </Badge>
                            <Badge
                              variant="outline"
                              className={findingStatusBadgeClass(finding.status)}
                            >
                              {finding.status}
                            </Badge>
                          </div>
                        </TableCell>

                        <TableCell className="text-xs">
                          <div className="space-y-0.5">
                            {finding.isOverdueSla ? (
                              <Badge
                                variant="outline"
                                className="gap-1 border-red-300 bg-red-50 text-red-700"
                              >
                                <Clock className="h-3 w-3" />
                                Overdue SLA
                              </Badge>
                            ) : finding.slaDueAt && finding.status === 'Open' ? (
                              <span className="text-[11px] text-muted-foreground">
                                Due {formatDateShort(finding.slaDueAt)}
                              </span>
                            ) : (
                              <span className="text-[11px] text-muted-foreground">—</span>
                            )}
                            <p className="text-[11px] text-muted-foreground">
                              Age: {ageDays}d
                            </p>
                          </div>
                        </TableCell>

                        <TableCell className="text-right">
                          <div className="flex flex-wrap justify-end gap-1">
                            {finding.workItemId ? (
                              <Badge variant="secondary" className="font-mono text-[11px]">
                                #{finding.workItemId}
                              </Badge>
                            ) : (
                              finding.status === 'Open' && (
                                <Button
                                  type="button"
                                  variant="outline"
                                  size="sm"
                                  className="h-7 px-2 text-xs"
                                  disabled={createWorkItemMutation.isPending}
                                  onClick={() => createWorkItemMutation.mutate(finding.id)}
                                >
                                  <Ticket className="mr-1 h-3 w-3" />
                                  Ticket
                                </Button>
                              )
                            )}
                            {finding.status === 'Open' && (
                              <Button
                                type="button"
                                variant="ghost"
                                size="sm"
                                className="h-7 px-2 text-xs"
                                onClick={() => setRequestingFinding(toModalFinding(finding))}
                              >
                                <ShieldOff className="mr-1 h-3 w-3" />
                                Suppress
                              </Button>
                            )}
                          </div>
                        </TableCell>
                      </TableRow>
                    )
                  })}
                </TableBody>
              </Table>

              {totalPages > 1 && (
                <div className="flex items-center justify-between border-t pt-4 text-xs text-muted-foreground">
                  <span>
                    Page {page} of {totalPages} ({totalCount} total)
                  </span>
                  <div className="flex gap-2">
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={page <= 1}
                      onClick={() => {
                        setPage((p) => Math.max(1, p - 1))
                        setSelectedIds(new Set())
                      }}
                    >
                      Previous
                    </Button>
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={page >= totalPages}
                      onClick={() => {
                        setPage((p) => p + 1)
                        setSelectedIds(new Set())
                      }}
                    >
                      Next
                    </Button>
                  </div>
                </div>
              )}
            </>
          )}
        </CardContent>
      </Card>

      {detail && (
        <FindingDrawer
          finding={detail}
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
        onSubmitted={(msg) => {
          setActionError(null)
          setNotice(msg)
          void queryClient.invalidateQueries({ queryKey: ['global-findings'] })
        }}
      />
    </div>
  )
}
