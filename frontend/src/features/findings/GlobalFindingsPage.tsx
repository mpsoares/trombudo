import { SlaIndicator } from '@/features/sla/SlaIndicator'
import { CreateWorkItemsDialog } from './CreateWorkItemsDialog'
import { LinkedFindingDrawer } from './LinkedFindingDrawer'
import { RemediationPlanView } from './RemediationPlanView'
import { TicketLink } from './TicketLink'
import { ReachabilityBadge, ReachabilityFilterSelect } from './Reachability'
import { ScopeBadges, ScopeFilterSelect, UnconfirmedBadge } from '@/features/assessment/Assessment'
import { ReferenceLinks } from '@/components/ReferenceLinks'
import { useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Download,
  Flame,
  Search,
  ShieldAlert,
  ShieldOff,
  SlidersHorizontal,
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
import { awaitsSuppressionReview, SuppressionStateBadge } from '@/features/suppressions/FindingSuppression'
import { RequestSuppressionModal } from '@/features/suppressions/RequestSuppressionModal'
import { apiClient, extractErrorMessage, saveBlob } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import {
  findingStatusBadgeClass,
  formatEpss,
  severityBadgeClass,
  tierBadgeClass,
  tierLabel,
  toNumber,
} from '@/lib/format'
import { Link, useRouter, useUrlParam } from '@/lib/router'
import { useDraft } from '@/lib/use-draft'
import { cn } from '@/lib/utils'
import { activePreset, filterCount, parseTriageView, presetFilters, triageUrl, type PresetId, type TriageView } from './triage-view'

type GlobalFindingListItem = components['schemas']['GlobalFindingListItem']
type FindingListItem = components['schemas']['FindingListItem']
type FindingSeverity = components['schemas']['FindingSeverity']
type FindingStatus = components['schemas']['FindingStatus']
type FindingType = components['schemas']['FindingType']
type ProjectCriticalityTier = components['schemas']['ProjectCriticalityTier']

const PAGE_SIZE = 25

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
    sla: item.sla,
    workItemId: item.workItemId,
    reachability: item.reachability,
    scope: item.scope,
    isExcluded: item.isExcluded,
    isUnconfirmed: item.isUnconfirmed,
    isNonProduction: item.isNonProduction,
    components: item.components,
    componentCount: item.componentCount,
    suppression: item.suppression,
  }
}

export function GlobalFindingsPage() {
  const auth = useAuth()
  const { search: urlSearch, navigate } = useRouter()
  const queryClient = useQueryClient()
  const isRemediationView = auth.isAnyAuditor && new URLSearchParams(urlSearch).get('view') === 'remediation'

  const triage = parseTriageView(urlSearch)
  const { status, severity, type, isKev, reachability, scope, overdueSlaOnly, fixableOnly, groupId, tier, page } = triage
  const currentPreset = activePreset(triage)
  const activeFilters = filterCount(triage)
  const [filtersOpen, setFiltersOpen] = useState(false)
  const [searchInput, setSearchInput] = useDraft(triage.search)
  const [teamInput, setTeamInput] = useDraft(triage.team)
  const [vendorInput, setVendorInput] = useDraft(triage.vendor)

  /** Filters live in the URL. Any change but a page change goes back to page 1. */
  function update(change: Partial<TriageView>, options?: { replace?: boolean }) {
    navigate(triageUrl({ ...triage, page: 1, ...change }), { ...options, scroll: false })
  }

  const [selection, setSelection] = useState<{ view: string; ids: string[] }>({ view: '', ids: [] })
  const [ticketIds, setTicketIds] = useState<string[] | null>(null)
  const [detailId, setDetailId] = useUrlParam('finding')
  const [requestingFinding, setRequestingFinding] = useState<FindingListItem | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [actionError, setActionError] = useState<string | null>(null)
  const [isExporting, setIsExporting] = useState(false)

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

  const parsedMinEpss = triage.minEpss.trim() ? Number(triage.minEpss) : undefined
  const validMinEpss =
    parsedMinEpss !== undefined && Number.isFinite(parsedMinEpss) && parsedMinEpss >= 0
      ? parsedMinEpss
      : undefined

  // The list and the CSV export must select the same findings.
  const filters = {
    status: status || undefined,
    severity: severity || undefined,
    type: type || undefined,
    isKev: isKev ? true : undefined,
    reachability: reachability || undefined,
    scope: scope || undefined,
    overdueSlaOnly: overdueSlaOnly ? true : undefined,
    fixableOnly: fixableOnly ? true : undefined,
    hasWorkItem: triage.ticket === 'all' ? undefined : triage.ticket === 'with',
    minEpss: validMinEpss,
    groupId: groupId || undefined,
    tier: tier || undefined,
    team: triage.team || undefined,
    origin: triage.origin || undefined,
    vendor: triage.vendor || undefined,
    search: triage.search || undefined,
  }

  const findingsQuery = useQuery({
    queryKey: [
      'global-findings',
      {
        ...filters,
        page,
        pageSize: PAGE_SIZE,
      },
    ],
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/findings', {
        params: {
          query: {
            ...filters,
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
  const detailRow = items.find((f) => f.id === detailId)
  const totalCount = toNumber(findingsQuery.data?.totalCount)
  const totalPages = Math.max(1, Math.ceil(totalCount / PAGE_SIZE))

  async function handleExportCsv() {
    setIsExporting(true)
    setActionError(null)
    try {
      const { data, error } = await apiClient.GET('/api/v1/findings/export', {
        params: { query: filters },
        parseAs: 'blob',
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to export CSV'))
      }
      saveBlob(data, `tromba-findings-triage-${new Date().toISOString().slice(0, 10)}.csv`)
      setNotice('Exported every finding that matches the current filters to CSV.')
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to export CSV')
    } finally {
      setIsExporting(false)
    }
  }

  // A selection belongs to the filters and page it was made on. Only findings the user can still see count as selected.
  const view = JSON.stringify([filters, page])
  const selectableOnPage = items.filter((f) => f.status === 'Open' && !f.workItemId)
  if (selection.view !== view) {
    setSelection({ view, ids: [] })
  }
  const selectedIds =
    selection.view === view ? selectableOnPage.map((f) => f.id).filter((id) => selection.ids.includes(id)) : []
  const allSelectableChecked = selectableOnPage.length > 0 && selectedIds.length === selectableOnPage.length

  function toggleAllOnPage() {
    setSelection({ view, ids: allSelectableChecked ? [] : selectableOnPage.map((f) => f.id) })
  }

  function toggleOne(id: string) {
    setSelection({
      view,
      ids: selectedIds.includes(id) ? selectedIds.filter((x) => x !== id) : [...selectedIds, id],
    })
  }

  const presets: Array<{ id: PresetId; label: string }> = [
    { id: 'all-open', label: 'All Open' },
    { id: 'kev', label: 'KEV & Unpatched' },
    { id: 'overdue', label: 'Overdue SLA' },
    { id: 'no-ticket', label: 'No Ticket Yet' },
    { id: 'fixable', label: 'Fixable Upgrades' },
    { id: 'high-epss', label: 'High EPSS (≥50%)' },
  ]

  return (
    <div className="space-y-6">
      {auth.isAnyAuditor && (
        <div className="flex flex-wrap gap-1.5 border-b pb-3">
          <Button
            type="button"
            size="sm"
            variant={!isRemediationView ? 'default' : 'outline'}
            onClick={() => navigate('/findings', { scroll: false })}
          >
            <ShieldAlert className="mr-1.5 h-3.5 w-3.5" />
            Findings Inbox
          </Button>
          <Button
            type="button"
            size="sm"
            variant={isRemediationView ? 'default' : 'outline'}
            onClick={() => navigate('/findings?view=remediation', { scroll: false })}
          >
            <Wrench className="mr-1.5 h-3.5 w-3.5" />
            Remediation Plan
          </Button>
        </div>
      )}

      {isRemediationView ? (
        <RemediationPlanView mode="global" />
      ) : (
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
            <div data-tour="findings.actions" className="flex flex-wrap items-center gap-2">
              {selectedIds.length > 0 && (
                <Button type="button" size="sm" onClick={() => setTicketIds(selectedIds)}>
                  <Ticket className="mr-1.5 h-4 w-4" />
                  Create ticket for {selectedIds.length} finding{selectedIds.length === 1 ? '' : 's'}…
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
          <div data-tour="findings.presets" className="flex flex-wrap items-center gap-1.5">
            <span className="mr-1 text-xs font-semibold uppercase tracking-wider text-muted-foreground">
              Presets
            </span>
            {presets.map((p) => (
              <button
                key={p.id}
                type="button"
                aria-pressed={currentPreset === p.id}
                onClick={() => update(presetFilters(p.id))}
                className={`rounded-full border px-3 py-1 text-xs font-medium transition-colors ${
                  currentPreset === p.id
                    ? 'border-primary bg-primary text-primary-foreground'
                    : 'border-border bg-background text-muted-foreground hover:bg-accent hover:text-foreground'
                }`}
              >
                {p.label}
              </button>
            ))}
          </div>

          {/* Filter Form */}
          <form data-tour="findings.filters"
            className="grid gap-2 sm:grid-cols-2 lg:grid-cols-6"
            onSubmit={(e) => {
              e.preventDefault()
              update({ search: searchInput.trim(), team: teamInput.trim(), vendor: vendorInput.trim() })
            }}
          >
            <div className="flex gap-2 lg:col-span-2">
              <div className="relative min-w-0 flex-1">
                <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
                <Input
                  value={searchInput}
                  onChange={(e) => setSearchInput(e.target.value)}
                  placeholder="Search CVE, package, or project…"
                  aria-label="Search CVE, package, or project"
                  enterKeyHint="search"
                  className="pl-8"
                />
              </div>
              <Button
                type="button"
                variant="outline"
                className="sm:hidden"
                aria-expanded={filtersOpen}
                aria-controls="triage-filters"
                onClick={() => setFiltersOpen(!filtersOpen)}
              >
                <SlidersHorizontal className="h-4 w-4" />
                Filters{activeFilters > 0 && ` (${activeFilters})`}
              </Button>
            </div>

            {/* On a phone the filters would push the first finding off the screen, so they open on demand. */}
            <div id="triage-filters" className={cn('contents', !filtersOpen && 'max-sm:hidden')}>

              <ReachabilityFilterSelect
                value={reachability}
                onChange={(value) => update({ reachability: value })}
              />

              <ScopeFilterSelect
                value={scope}
                onChange={(value) => update({ scope: value })}
              />

              <Select
                aria-label="Filter by status"
                value={status}
                onChange={(e) => update({ status: e.target.value as FindingStatus | '' })}
              >
                <option value="">All statuses</option>
                <option value="Open">Open</option>
                <option value="Suppressed">Suppressed</option>
                <option value="Resolved">Resolved</option>
              </Select>

              <Select
                aria-label="Filter by severity"
                value={severity}
                onChange={(e) => update({ severity: e.target.value as FindingSeverity | '' })}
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
                onChange={(e) => update({ groupId: e.target.value })}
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
                onChange={(e) => update({ tier: e.target.value as '' | ProjectCriticalityTier })}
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
                onChange={(e) => update({ type: e.target.value as FindingType | '' })}
              >
                <option value="">All types</option>
                <option value="Vulnerability">Vulnerability</option>
                <option value="License">License</option>
              </Select>

              <Select
                aria-label="Filter by ticket status"
                value={triage.ticket}
                onChange={(e) => update({ ticket: e.target.value as 'all' | 'without' | 'with' })}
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

              <Select
                aria-label="Filter by origin"
                value={triage.origin}
                onChange={(e) => update({ origin: e.target.value })}
              >
                <option value="">Any origin</option>
                <option value="first-party">First party</option>
                <option value="third-party">Third party (vendor)</option>
              </Select>

              <Input
                aria-label="Filter by vendor"
                value={vendorInput}
                onChange={(e) => setVendorInput(e.target.value)}
                placeholder="Vendor…"
              />

              <Input
                type="number"
                min="0"
                max="1"
                step="0.05"
                value={triage.minEpss}
                onChange={(e) => update({ minEpss: e.target.value }, { replace: true })}
                placeholder="Min EPSS (0-1)"
              />

              <div className="flex flex-wrap items-center gap-3 text-xs lg:col-span-2">
                <label className="inline-flex cursor-pointer items-center gap-1.5">
                  <input
                    type="checkbox"
                    checked={isKev}
                    onChange={(e) => update({ isKev: e.target.checked })}
                    className="h-3.5 w-3.5 accent-primary"
                  />
                  <span>KEV only</span>
                </label>
                <label className="inline-flex cursor-pointer items-center gap-1.5">
                  <input
                    type="checkbox"
                    checked={overdueSlaOnly}
                    onChange={(e) => update({ overdueSlaOnly: e.target.checked })}
                    className="h-3.5 w-3.5 accent-primary"
                  />
                  <span>Overdue SLA</span>
                </label>
                <label className="inline-flex cursor-pointer items-center gap-1.5">
                  <input
                    type="checkbox"
                    checked={fixableOnly}
                    onChange={(e) => update({ fixableOnly: e.target.checked })}
                    className="h-3.5 w-3.5 accent-primary"
                  />
                  <span>Fixable</span>
                </label>
                <Button type="submit" size="sm" variant="secondary" className="ml-auto">
                  Apply
                </Button>
              </div>
            </div>
          </form>
        </CardHeader>

        <CardContent data-tour="findings.table" className="space-y-4">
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
              {totalCount > 0 ? (
                <>
                  There is no page {page} for these filters.{' '}
                  <button type="button" className="text-primary underline" onClick={() => update({ page: 1 })}>
                    Go to the first page
                  </button>
                </>
              ) : (
                'No findings match the current triage filters.'
              )}
            </p>
          ) : (
            <>
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
                <span>
                  Showing {items.length} of {totalCount} matching finding
                  {totalCount === 1 ? '' : 's'}
                </span>
                {selectableOnPage.length > 0 && (
                  <label className="inline-flex items-center gap-1.5 lg:hidden">
                    <input
                      type="checkbox"
                      checked={allSelectableChecked}
                      onChange={toggleAllOnPage}
                      className="h-3.5 w-3.5 accent-primary"
                    />
                    Select all without a ticket
                  </label>
                )}
              </div>

              {/* Below lg the table does not fit, so each row becomes a card. */}
              <Table className="max-lg:block">
                <TableHeader className="max-lg:hidden">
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
                <TableBody className="max-lg:block max-lg:space-y-3 max-lg:[&_tr:last-child]:border">
                  {items.map((finding) => {
                    const canBulkTicket = finding.status === 'Open' && !finding.workItemId
                    const ageDays = toNumber(finding.ageDays)
                    return (
                      <TableRow
                        key={finding.id}
                        className="max-lg:relative max-lg:block max-lg:rounded-md max-lg:border max-lg:p-3 max-lg:[&>td]:block max-lg:[&>td]:p-0 max-lg:[&>td+td]:mt-2 max-lg:[&>td:first-child]:absolute max-lg:[&>td:first-child]:right-3 max-lg:[&>td:first-child]:top-3 max-lg:[&>td:nth-child(2)]:mt-0 max-lg:[&>td:nth-child(2)]:pr-8"
                      >
                        <TableCell>
                          <input
                            type="checkbox"
                            aria-label={`Select ${finding.externalId}`}
                            checked={selectedIds.includes(finding.id)}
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
                                onClick={() => setDetailId(finding.id)}>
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
                            <SuppressionStateBadge finding={finding} />
                          </div>
                        </TableCell>

                        <TableCell className="text-xs">
                          <div className="space-y-0.5">
                            <SlaIndicator sla={finding.sla} />
                            <p className="text-[11px] text-muted-foreground">
                              Age: {ageDays}d
                            </p>
                          </div>
                        </TableCell>

                        <TableCell className="text-right">
                          <div className="flex flex-wrap gap-1 lg:justify-end">
                            {finding.workItemId ? (
                              <TicketLink projectId={finding.projectId} workItemId={finding.workItemId} workItemUrl={finding.workItemUrl} workItemProvider={finding.workItemProvider} />
                            ) : (
                              finding.status === 'Open' && (
                                <Button
                                  type="button"
                                  variant="outline"
                                  size="sm"
                                  className="h-7 px-2 text-xs"
                                  onClick={() => setTicketIds([finding.id])}
                                >
                                  <Ticket className="mr-1 h-3 w-3" />
                                  Ticket
                                </Button>
                              )
                            )}
                            {finding.status === 'Open' && !awaitsSuppressionReview(finding) && (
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
                      onClick={() => update({ page: page - 1 })}
                    >
                      Previous
                    </Button>
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={page >= totalPages}
                      onClick={() => update({ page: page + 1 })}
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
      )}

      {detailId && (
        <LinkedFindingDrawer
          id={detailId}
          row={detailRow && toModalFinding(detailRow)}
          onClose={() => setDetailId(null)}
          onTicket={(finding) => {
            setDetailId(null)
            setTicketIds([finding.id])
          }}
          onSuppress={(finding) => {
            setDetailId(null)
            setRequestingFinding(finding)
          }}
        />
      )}
      {ticketIds && (
        <CreateWorkItemsDialog
          findingIds={ticketIds}
          onClose={() => setTicketIds(null)}
          onDone={(result) => {
            setTicketIds(null)
            setSelection({ view, ids: [] })
            setNotice(result.notice)
            setActionError(result.error)
            void queryClient.invalidateQueries({ queryKey: ['global-findings'] })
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
