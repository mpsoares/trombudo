import { ReferenceLinks } from '@/components/ReferenceLinks'
import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  AlertTriangle,
  ArrowRight,
  Clock,
  Flame,
  FolderKanban,
  Radio,
  Scale,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  TrendingDown,
  Users,
  Wrench,
} from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { AssessmentHealthCard, ScopeBreakdownCard } from '@/features/assessment/Assessment'
import { BurnDownChart } from '@/features/dashboard/BurnDownChart'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import {
  formatDateTime,
  formatDurationHours,
  formatEpss,
  formatGrade,
  formatShare,
  gradeBadgeClass,
  licenseDecisionBadgeClass,
  severityBadgeClass,
  tierBadgeClass,
  tierLabel,
  toNumber,
} from '@/lib/format'
import { parseTriageView, presetFilters, triageUrl, type TriageView } from '@/features/findings/triage-view'
import { Link, useRouter } from '@/lib/router'
import { useDraft } from '@/lib/use-draft'


export function ExecutiveDashboardPage() {
  const { search: urlSearch, navigate } = useRouter()

  // The scope lives in the URL, so it can be shared and survives a drill-down and Back.
  const params = new URLSearchParams(urlSearch)
  const days = ([30, 90, 180] as const).find((d) => String(d) === params.get('days')) ?? 30
  const { groupId, tier, team } = parseTriageView(urlSearch)
  const [teamInput, setTeamInput] = useDraft(team)

  function updateScope(change: { days?: number; groupId?: string; tier?: string; team?: string }) {
    const next = new URLSearchParams()
    for (const [key, value] of Object.entries({ days, groupId, tier, team, ...change })) {
      if (value && value !== 30) next.set(key, String(value))
    }
    navigate(next.size > 0 ? `/dashboard?${next}` : '/dashboard', { scroll: false })
  }

  /** The inbox with this dashboard's scope, so the number clicked and the list agree. */
  const inboxUrl = (filters: Partial<TriageView> = {}) => triageUrl({ ...filters, groupId, tier, team })
  /** For links next to a count of open findings. Those counts leave out development and test dependencies. */
  const countedUrl = (filters: Partial<TriageView> = {}) => inboxUrl({ ...filters, scope: 'production' })

  const [breakdownTab, setBreakdownTab] = useState<'groups' | 'teams'>('groups')
  const [radarTab, setRadarTab] = useState<'at-risk' | 'stale'>('at-risk')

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

  const overviewQuery = useQuery({
    queryKey: ['dashboard-overview', { days, groupId, tier, team }],
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/dashboard/overview', {
        params: {
          query: {
            days,
            staleDays: 14,
            groupId: groupId || undefined,
            tier: tier || undefined,
            team: team || undefined,
          },
        },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load security posture overview'))
      }
      return data
    },
  })

  const data = overviewQuery.data
  const hasScopeFilters = Boolean(groupId || tier || team)

  const openTotal = toNumber(data?.openFindings.total)
  const openCrit = toNumber(data?.openFindings.critical)
  const openHigh = toNumber(data?.openFindings.high)
  const openMed = toNumber(data?.openFindings.medium)
  const openLow = toNumber(data?.openFindings.low)
  const kevOpen = toNumber(data?.kevOpenCount)
  const fixableOpen = toNumber(data?.fixableOpenCount)
  const overdueTotal = toNumber(data?.overdueSlaCount)
  const overdueByPriority = [
    ['KEV', toNumber(data?.slaMetrics.overdueKev)],
    ['Critical', toNumber(data?.slaMetrics.overdueCritical)],
    ['High', toNumber(data?.slaMetrics.overdueHigh)],
    ['Medium', toNumber(data?.slaMetrics.overdueMedium)],
  ] as const
  const overdueLow = overdueTotal - overdueByPriority.reduce((count, [, value]) => count + value, 0)
  const overdueSummary = [...overdueByPriority, ['Low', overdueLow] as const]
    .filter(([, value]) => value > 0)
    .map(([label, value]) => `${value} ${label}`)
    .join(' · ')
  const healthScore = data?.healthScore == null ? null : toNumber(data.healthScore)
  const healthGrade = data?.healthGrade ?? null
  const noDataProjects = toNumber(data?.noDataProjectsCount)

  return (
    <div className="space-y-6">
      {/* Scope & Time Window Filter Bar */}
      <Card data-tour="dashboard.filters">
        <CardContent className="flex flex-col gap-3 p-4 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
              Window
            </span>
            <div className="inline-flex rounded-md border bg-muted/40 p-0.5">
              {([30, 90, 180] as const).map((w) => (
                <button
                  key={w}
                  type="button"
                  onClick={() => updateScope({ days: w })}
                  className={`rounded px-2.5 py-1 text-xs font-medium transition-colors ${
                    days === w
                      ? 'bg-background text-foreground shadow-xs'
                      : 'text-muted-foreground hover:text-foreground'
                  }`}
                >
                  {w}d
                </button>
              ))}
            </div>
          </div>

          <form
            className="flex flex-wrap items-center gap-2"
            onSubmit={(e) => {
              e.preventDefault()
              updateScope({ team: teamInput.trim() })
            }}
          >
            <Select
              aria-label="Scope by product group"
              value={groupId}
              onChange={(e) => updateScope({ groupId: e.target.value })}
              className="h-8 w-44 text-xs"
            >
              <option value="">All product groups</option>
              {(groupsQuery.data ?? []).map((g) => (
                <option key={g.id} value={g.id}>
                  {g.name}
                </option>
              ))}
            </Select>

            <Select
              aria-label="Scope by criticality tier"
              value={tier}
              onChange={(e) => updateScope({ tier: e.target.value })}
              className="h-8 w-40 text-xs"
            >
              <option value="">All tiers</option>
              <option value="Tier1">Tier 1 · Critical</option>
              <option value="Tier2">Tier 2 · Prod</option>
              <option value="Tier3">Tier 3 · Internal</option>
              <option value="Experimental">Experimental</option>
            </Select>

            <Input
              value={teamInput}
              onChange={(e) => setTeamInput(e.target.value)}
              placeholder="Owner team…"
              className="h-8 w-36 text-xs"
            />
            <Button type="submit" size="sm" variant="secondary" className="h-8 text-xs">
              Apply
            </Button>
            {hasScopeFilters && (
              <Button
                type="button"
                size="sm"
                variant="ghost"
                className="h-8 text-xs"
                onClick={() => {
                  setTeamInput('')
                  updateScope({ groupId: '', tier: '', team: '' })
                }}
              >
                Reset
              </Button>
            )}
          </form>
        </CardContent>
      </Card>

      {overviewQuery.isPending ? (
        <p className="py-12 text-center text-sm text-muted-foreground">
          Computing organization security posture…
        </p>
      ) : overviewQuery.isError || !data ? (
        <div className="rounded-md border border-destructive/30 bg-destructive/5 p-4 text-sm text-destructive">
          {overviewQuery.error instanceof Error
            ? overviewQuery.error.message
            : 'Failed to load dashboard overview'}
        </div>
      ) : (
        <>
          {/* Hero KPI Cards */}
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-5">
            {/* 1. Health Grade */}
            <Card data-tour="dashboard.grade">
              <CardHeader className="flex flex-row items-center justify-between pb-2">
                <CardDescription>Security Health Grade</CardDescription>
                <ShieldCheck className="h-4 w-4 text-muted-foreground" />
              </CardHeader>
              <CardContent className="space-y-2">
                <div className="flex items-center gap-3">
                  <span
                    className={`inline-flex h-11 w-11 items-center justify-center rounded-lg border text-xl font-bold ${gradeBadgeClass(healthGrade)}`}
                  >
                    {healthGrade ?? '—'}
                  </span>
                  <div>
                    <p className="text-2xl font-bold leading-none">
                      {healthScore ?? 'No data'}
                      {healthScore !== null && (
                        <span className="text-xs font-normal text-muted-foreground">/100</span>
                      )}
                    </p>
                    <p className="mt-1 text-xs text-muted-foreground">
                      {toNumber(data.activeProjectsCount)} active project
                      {toNumber(data.activeProjectsCount) === 1 ? '' : 's'}
                    </p>
                  </div>
                </div>
                <div className="h-1.5 w-full overflow-hidden rounded-full bg-secondary">
                  <div
                    className="h-full rounded-full bg-primary transition-all"
                    style={{ width: `${healthScore ?? 0}%` }}
                  />
                </div>
                {noDataProjects > 0 && (
                  <p className="text-xs text-amber-700">
                    {noDataProjects} project{noDataProjects === 1 ? ' has' : 's have'} no data and{' '}
                    {noDataProjects === 1 ? 'is' : 'are'} not scored.
                  </p>
                )}
              </CardContent>
            </Card>

            {/* 2. Open Findings & KEV */}
            <Card data-tour="dashboard.open">
              <CardHeader className="flex flex-row items-center justify-between pb-2">
                <CardDescription>Open Findings</CardDescription>
                <ShieldAlert className="h-4 w-4 text-destructive" />
              </CardHeader>
              <CardContent className="space-y-2">
                <div className="flex items-baseline gap-2">
                  <p className="text-2xl font-bold">{openTotal}</p>
                  {kevOpen > 0 && (
                    <Badge
                      variant="outline"
                      className="cursor-pointer border-red-300 bg-red-100 text-red-800"
                      onClick={() => navigate(countedUrl(presetFilters('kev')))}
                    >
                      <Flame className="mr-1 h-3 w-3" />
                      {kevOpen} KEV
                    </Badge>
                  )}
                </div>
                <div className="flex flex-wrap gap-1 text-[11px]">
                  <span className="rounded bg-red-100 px-1.5 py-0.5 font-medium text-red-800">
                    {openCrit} Crit
                  </span>
                  <span className="rounded bg-orange-100 px-1.5 py-0.5 font-medium text-orange-800">
                    {openHigh} High
                  </span>
                  <span className="rounded bg-amber-100 px-1.5 py-0.5 font-medium text-amber-800">
                    {openMed} Med
                  </span>
                </div>
              </CardContent>
            </Card>

            {/* 3. SLA Overdue & MTTR */}
            <Card data-tour="dashboard.sla">
              <CardHeader className="flex flex-row items-center justify-between pb-2">
                <CardDescription className="flex items-center justify-between">
                  SLA Overdue / MTTR
                  <button type="button" className="text-primary hover:underline" onClick={() => navigate('/sla')}>View SLA history</button>
                </CardDescription>
                <Clock className="h-4 w-4 text-muted-foreground" />
              </CardHeader>
              <CardContent className="space-y-1.5">
                <div className="flex items-baseline justify-between">
                  <button
                    type="button"
                    onClick={() => navigate(inboxUrl(presetFilters('overdue')))}
                    className={`text-2xl font-bold hover:underline ${
                      overdueTotal > 0 ? 'text-destructive' : 'text-emerald-700'
                    }`}
                  >
                    {overdueTotal}
                  </button>
                  <span className="text-xs text-muted-foreground">
                    MTTR:{' '}
                    <strong className="text-foreground">
                      {formatDurationHours(data.slaMetrics.overallMttrHours)}
                    </strong>
                  </span>
                </div>
                {overdueTotal > 0 && <p className="text-xs text-muted-foreground">{overdueSummary}</p>}
                <p className="text-xs text-muted-foreground">
                  {toNumber(data.slaMetrics.resolvedInWindowCount)} resolved in last {days}d and not reopened
                </p>
              </CardContent>
            </Card>

            {/* 4. Fixable Quick Wins */}
            <Card data-tour="dashboard.fixable">
              <CardHeader className="flex flex-row items-center justify-between pb-2">
                <CardDescription>Fixable Findings</CardDescription>
                <Wrench className="h-4 w-4 text-muted-foreground" />
              </CardHeader>
              <CardContent className="space-y-1.5">
                <div className="flex items-baseline justify-between">
                  <p className="text-2xl font-bold">{fixableOpen}</p>
                  <Badge variant="secondary">{formatShare(fixableOpen, openTotal)} fixable</Badge>
                </div>
                <button
                  type="button"
                  onClick={() => navigate(countedUrl(presetFilters('fixable')))}
                  className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline"
                >
                  Open fixable triage queue
                  <ArrowRight className="h-3 w-3" />
                </button>
              </CardContent>
            </Card>

            {/* 5. Governance & CI Radar */}
            <Card data-tour="dashboard.governance">
              <CardHeader className="flex flex-row items-center justify-between pb-2">
                <CardDescription>Governance & Radar</CardDescription>
                <Radio className="h-4 w-4 text-muted-foreground" />
              </CardHeader>
              <CardContent className="space-y-1 text-xs">
                <div className="flex items-center justify-between">
                  <span className="text-muted-foreground">Pending suppressions</span>
                  <Link to="/suppressions" className="font-semibold text-foreground hover:underline">
                    {toNumber(data.pendingSuppressionsCount)}
                  </Link>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-muted-foreground">Expiring (&le;14d)</span>
                  <Link to="/suppressions" className="font-semibold text-amber-700 hover:underline">
                    {toNumber(data.expiringSuppressionsCount)}
                  </Link>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-muted-foreground">Stale projects (&gt;14d)</span>
                  <span
                    className={`font-semibold ${
                      data.staleProjects.length > 0 ? 'text-destructive' : 'text-emerald-700'
                    }`}
                  >
                    {data.staleProjects.length}
                  </span>
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Row 2: Burn-Down Chart + Severity & License Posture */}
          <div className="grid gap-4 lg:grid-cols-12">
            <Card data-tour="dashboard.trend" className="lg:col-span-7">
              <CardHeader className="flex flex-row items-start justify-between gap-2">
                <div>
                  <CardTitle className="flex items-center gap-2 text-base">
                    <TrendingDown className="h-4 w-4 text-muted-foreground" />
                    Vulnerability Burn-Down Trend ({days}d)
                  </CardTitle>
                  <CardDescription>
                    Stacked open findings over time across scoped active projects. Hover any date
                    for new vs resolved counts.
                  </CardDescription>
                </div>
                <Link
                  to={countedUrl()}
                  className="inline-flex shrink-0 items-center gap-1 text-xs font-medium text-primary hover:underline"
                >
                  Triage Inbox
                  <ArrowRight className="h-3.5 w-3.5" />
                </Link>
              </CardHeader>
              <CardContent>
                <BurnDownChart points={data.trend} />
              </CardContent>
            </Card>

            <Card data-tour="dashboard.licenses" className="lg:col-span-5">
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-base">
                  <Scale className="h-4 w-4 text-muted-foreground" />
                  Org License & SBOM Posture
                </CardTitle>
                <CardDescription>
                  {toNumber(data.totalDependenciesCount).toLocaleString()} total tracked
                  dependencies across active repositories.
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                {/* Severity distribution bar */}
                {openTotal > 0 && (
                  <div className="space-y-1.5">
                    <div className="flex justify-between text-[11px] text-muted-foreground">
                      <span>Open Severity Mix</span>
                      <span>{openTotal} total</span>
                    </div>
                    <div className="flex h-2.5 w-full overflow-hidden rounded-full bg-secondary">
                      {openCrit > 0 && (
                        <div
                          className="bg-red-500"
                          style={{ width: `${(openCrit / openTotal) * 100}%` }}
                          title={`Critical: ${openCrit}`}
                        />
                      )}
                      {openHigh > 0 && (
                        <div
                          className="bg-orange-500"
                          style={{ width: `${(openHigh / openTotal) * 100}%` }}
                          title={`High: ${openHigh}`}
                        />
                      )}
                      {openMed > 0 && (
                        <div
                          className="bg-amber-400"
                          style={{ width: `${(openMed / openTotal) * 100}%` }}
                          title={`Medium: ${openMed}`}
                        />
                      )}
                      {openLow > 0 && (
                        <div
                          className="bg-sky-400"
                          style={{ width: `${(openLow / openTotal) * 100}%` }}
                          title={`Low: ${openLow}`}
                        />
                      )}
                    </div>
                  </div>
                )}

                {data.topLicenses.length === 0 ? (
                  <p className="py-6 text-center text-xs text-muted-foreground">
                    No SPDX license metadata recorded yet.
                  </p>
                ) : (
                  <div className="max-h-52 overflow-y-auto">
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>SPDX</TableHead>
                          <TableHead className="text-right">Pkgs</TableHead>
                          <TableHead className="text-right">Policy</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {data.topLicenses.slice(0, 8).map((lic) => {
                          const violations = toNumber(lic.openViolations)
                          return (
                            <TableRow key={lic.spdxId}>
                              <TableCell className="py-1.5 font-mono text-xs font-medium">
                                <ReferenceLinks id={lic.spdxId} license />
                                {violations > 0 && (
                                  <span className="ml-1.5 rounded bg-red-100 px-1 py-0.5 text-[10px] font-semibold text-red-800">
                                    {violations} open
                                  </span>
                                )}
                              </TableCell>
                              <TableCell className="py-1.5 text-right font-mono text-xs text-muted-foreground">
                                {toNumber(lic.packageCount)}
                              </TableCell>
                              <TableCell className="py-1.5 text-right">
                                {lic.globalPolicyDecision ? (
                                  <Badge
                                    variant="outline"
                                    className={licenseDecisionBadgeClass(lic.globalPolicyDecision)}
                                  >
                                    {lic.globalPolicyDecision}
                                  </Badge>
                                ) : (
                                  <span className="text-[11px] text-muted-foreground">Default</span>
                                )}
                              </TableCell>
                            </TableRow>
                          )
                        })}
                      </TableBody>
                    </Table>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>

          {/* Row 3: Quick-Win Remediation Leaderboard + Blast-Radius Hotspots */}
          <div className="grid gap-4 lg:grid-cols-2">
            <Card data-tour="dashboard.quick-wins">
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-base">
                  <Sparkles className="h-4 w-4 text-amber-500" />
                  Quick-Win Remediation Leaderboard
                </CardTitle>
                <CardDescription>
                  Highest-leverage package upgrades — each single upgrade eliminates the most open
                  Critical/High/KEV findings across projects.
                </CardDescription>
              </CardHeader>
              <CardContent>
                {data.quickWins.length === 0 ? (
                  <p className="py-8 text-center text-xs text-muted-foreground">
                    No open fixable vulnerabilities found in scope. Great job!
                  </p>
                ) : (
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Package & Target</TableHead>
                        <TableHead className="text-right">Impact</TableHead>
                        <TableHead className="text-right">Action</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {data.quickWins.map((win) => (
                        <TableRow key={`${win.ecosystem}:${win.packageName}`}>
                          <TableCell className="py-2">
                            <div className="space-y-0.5">
                              <div className="flex flex-wrap items-center gap-1.5">
                                <Badge variant="secondary" className="text-[10px]">
                                  {win.ecosystem}
                                </Badge>
                                <span className="font-mono text-xs font-semibold">
                                  {win.packageName}
                                </span>
                                <span className="font-mono text-xs text-emerald-700">
                                  → {win.recommendedVersion}
                                </span>
                              </div>
                              <p className="text-[11px] text-muted-foreground">
                                {toNumber(win.affectedProjectsCount)} project
                                {toNumber(win.affectedProjectsCount) === 1 ? '' : 's'}:{' '}
                                {win.sampleProjectSlugs.join(', ')}
                              </p>
                            </div>
                          </TableCell>
                          <TableCell className="py-2 text-right">
                            <div className="flex flex-wrap justify-end gap-1">
                              {toNumber(win.kevResolved) > 0 && (
                                <Badge variant="outline" className="border-red-300 bg-red-100 text-red-800">
                                  {toNumber(win.kevResolved)} KEV
                                </Badge>
                              )}
                              {toNumber(win.criticalResolved) > 0 && (
                                <Badge variant="outline" className={severityBadgeClass('Critical')}>
                                  -{toNumber(win.criticalResolved)} C
                                </Badge>
                              )}
                              {toNumber(win.highResolved) > 0 && (
                                <Badge variant="outline" className={severityBadgeClass('High')}>
                                  -{toNumber(win.highResolved)} H
                                </Badge>
                              )}
                              <Badge variant="outline">
                                {toNumber(win.totalFindingsResolved)} total
                              </Badge>
                            </div>
                          </TableCell>
                          <TableCell className="py-2 text-right">
                            <Button
                              type="button"
                              variant="ghost"
                              size="sm"
                              className="h-7 px-2 text-xs"
                              onClick={() =>
                                navigate(countedUrl({ search: win.packageName }))
                              }
                            >
                              Triage
                            </Button>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                )}
              </CardContent>
            </Card>

            <Card data-tour="dashboard.hotspots">
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-base">
                  <AlertTriangle className="h-4 w-4 text-destructive" />
                  Blast-Radius Hotspots
                </CardTitle>
                <CardDescription>
                  Open advisories & policy violations with the widest spread across repositories.
                </CardDescription>
              </CardHeader>
              <CardContent>
                {data.blastRadiusHotspots.length === 0 ? (
                  <p className="py-8 text-center text-xs text-muted-foreground">
                    No open advisories in scope.
                  </p>
                ) : (
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Advisory</TableHead>
                        <TableHead className="text-right">Spread</TableHead>
                        <TableHead className="text-right">Action</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {data.blastRadiusHotspots.map((spot) => (
                        <TableRow key={spot.externalId}>
                          <TableCell className="py-2">
                            <div className="space-y-0.5">
                              <div className="flex flex-wrap items-center gap-1.5">
                                <span className="font-mono text-xs font-semibold">
                                  <ReferenceLinks id={spot.externalId} license={spot.type === 'License'} />
                                </span>
                                <Badge variant="outline" className={severityBadgeClass(spot.severity)}>
                                  {spot.severity}
                                </Badge>
                                {spot.isKev && (
                                  <Badge variant="outline" className="border-red-300 bg-red-100 text-red-800">
                                    KEV
                                  </Badge>
                                )}
                                {spot.maxEpssScore !== null && (
                                  <span className="text-[11px] text-muted-foreground">
                                    EPSS {formatEpss(spot.maxEpssScore)}
                                  </span>
                                )}
                              </div>
                              <p className="text-[11px] text-muted-foreground">
                                {spot.packageNames.join(', ')}
                              </p>
                            </div>
                          </TableCell>
                          <TableCell className="py-2 text-right text-xs">
                            <p className="font-semibold">
                              {toNumber(spot.affectedProjectsCount)} proj
                            </p>
                            <p className="text-[11px] text-muted-foreground">
                              {toNumber(spot.openFindingCount)} open
                            </p>
                          </TableCell>
                          <TableCell className="py-2 text-right">
                            <Button
                              type="button"
                              variant="ghost"
                              size="sm"
                              className="h-7 px-2 text-xs"
                              onClick={() =>
                                navigate(countedUrl({ search: spot.externalId }))
                              }
                            >
                              Inspect
                            </Button>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                )}
              </CardContent>
            </Card>
          </div>

          {/* Row 4: Group/Team Posture + At-Risk & Stale Projects Radar */}
          <div className="grid gap-4 lg:grid-cols-2">
            <Card data-tour="dashboard.posture">
              <CardHeader className="flex flex-row items-center justify-between gap-2">
                <div>
                  <CardTitle className="text-base">Posture by Group & Team</CardTitle>
                  <CardDescription>
                    Weighted health grade across product groups and engineering teams.
                  </CardDescription>
                </div>
                <div className="inline-flex rounded-md border bg-muted/40 p-0.5 text-xs">
                  <button
                    type="button"
                    onClick={() => setBreakdownTab('groups')}
                    className={`inline-flex items-center gap-1 rounded px-2 py-1 font-medium ${
                      breakdownTab === 'groups'
                        ? 'bg-background text-foreground shadow-xs'
                        : 'text-muted-foreground'
                    }`}
                  >
                    <FolderKanban className="h-3 w-3" />
                    Groups
                  </button>
                  <button
                    type="button"
                    onClick={() => setBreakdownTab('teams')}
                    className={`inline-flex items-center gap-1 rounded px-2 py-1 font-medium ${
                      breakdownTab === 'teams'
                        ? 'bg-background text-foreground shadow-xs'
                        : 'text-muted-foreground'
                    }`}
                  >
                    <Users className="h-3 w-3" />
                    Teams
                  </button>
                </div>
              </CardHeader>
              <CardContent>
                {(breakdownTab === 'groups' ? data.byGroup : data.byTeam).length === 0 ? (
                  <p className="py-6 text-center text-xs text-muted-foreground">No data available.</p>
                ) : (
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>{breakdownTab === 'groups' ? 'Product Group' : 'Team'}</TableHead>
                        <TableHead className="text-right">Projects</TableHead>
                        <TableHead className="text-right">Open (C/H)</TableHead>
                        <TableHead className="text-right">Grade</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {(breakdownTab === 'groups' ? data.byGroup : data.byTeam).map((row) => (
                        <TableRow key={row.name}>
                          <TableCell className="py-2 text-xs font-medium">{row.name}</TableCell>
                          <TableCell className="py-2 text-right font-mono text-xs">
                            {toNumber(row.projectCount)}
                          </TableCell>
                          <TableCell className="py-2 text-right font-mono text-xs">
                            {toNumber(row.openFindings.total)}{' '}
                            <span className="text-muted-foreground">
                              ({toNumber(row.openFindings.critical)}/{toNumber(row.openFindings.high)})
                            </span>
                          </TableCell>
                          <TableCell className="py-2 text-right">
                            <Badge variant="outline" className={gradeBadgeClass(row.healthGrade)}>
                              {formatGrade(row.healthGrade, row.healthScore)}
                            </Badge>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                )}
              </CardContent>
            </Card>

            <Card data-tour="dashboard.radar">
              <CardHeader className="flex flex-row items-center justify-between gap-2">
                <div>
                  <CardTitle className="text-base">
                    {radarTab === 'at-risk' ? 'Highest-Risk Projects' : 'Stale & Unscanned Projects'}
                  </CardTitle>
                  <CardDescription>
                    {radarTab === 'at-risk'
                      ? 'Lowest health grades requiring immediate attention.'
                      : `Active projects with no scan in the last ${toNumber(data.staleDaysThreshold)} days.`}
                  </CardDescription>
                </div>
                <div className="inline-flex rounded-md border bg-muted/40 p-0.5 text-xs">
                  <button
                    type="button"
                    onClick={() => setRadarTab('at-risk')}
                    className={`rounded px-2 py-1 font-medium ${
                      radarTab === 'at-risk'
                        ? 'bg-background text-foreground shadow-xs'
                        : 'text-muted-foreground'
                    }`}
                  >
                    At-Risk ({data.atRiskProjects.length})
                  </button>
                  <button
                    type="button"
                    onClick={() => setRadarTab('stale')}
                    className={`rounded px-2 py-1 font-medium ${
                      radarTab === 'stale'
                        ? 'bg-background text-foreground shadow-xs'
                        : 'text-muted-foreground'
                    }`}
                  >
                    Stale ({data.staleProjects.length})
                  </button>
                </div>
              </CardHeader>
              <CardContent>
                {radarTab === 'at-risk' ? (
                  data.atRiskProjects.length === 0 ? (
                    <p className="py-6 text-center text-xs text-muted-foreground">
                      No projects with data yet.
                    </p>
                  ) : (
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>Project</TableHead>
                          <TableHead className="text-right">Open / SLA</TableHead>
                          <TableHead className="text-right">Grade</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {data.atRiskProjects.map((proj) => (
                          <TableRow key={proj.projectId}>
                            <TableCell className="py-2">
                              <div className="flex flex-wrap items-center gap-1.5">
                                <Link
                                  to={`/projects/${proj.projectId}`}
                                  className="text-xs font-semibold text-foreground hover:underline"
                                >
                                  {proj.name}
                                </Link>
                                <Badge
                                  variant="outline"
                                  className={tierBadgeClass(proj.criticalityTier)}
                                >
                                  {tierLabel(proj.criticalityTier)}
                                </Badge>
                              </div>
                              <p className="text-[11px] text-muted-foreground">
                                {proj.groupName ?? 'Ungrouped'}
                                {proj.ownerTeam ? ` · ${proj.ownerTeam}` : ''}
                              </p>
                            </TableCell>
                            <TableCell className="py-2 text-right text-xs">
                              <span className="font-mono">{toNumber(proj.openFindings.total)}</span>{' '}
                              <span className="text-muted-foreground">
                                ({toNumber(proj.openFindings.critical)}C/
                                {toNumber(proj.openFindings.high)}H)
                              </span>
                              {toNumber(proj.overdueSlaCount) > 0 && (
                                <p className="text-[11px] font-medium text-destructive">
                                  {toNumber(proj.overdueSlaCount)} overdue SLA
                                </p>
                              )}
                            </TableCell>
                            <TableCell className="py-2 text-right">
                              <Badge
                                variant="outline"
                                className={gradeBadgeClass(proj.healthGrade)}
                              >
                                {proj.healthGrade} · {toNumber(proj.healthScore)}
                              </Badge>
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  )
                ) : data.staleProjects.length === 0 ? (
                  <p className="py-6 text-center text-xs text-emerald-700">
                    All active projects have been scanned within the last{' '}
                    {toNumber(data.staleDaysThreshold)} days!
                  </p>
                ) : (
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Project</TableHead>
                        <TableHead>Owner</TableHead>
                        <TableHead className="text-right">Last Scan</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {data.staleProjects.map((proj) => (
                        <TableRow key={proj.projectId}>
                          <TableCell className="py-2">
                            <Link
                              to={`/projects/${proj.projectId}`}
                              className="text-xs font-semibold text-foreground hover:underline"
                            >
                              {proj.name}
                            </Link>
                            <p className="font-mono text-[11px] text-muted-foreground">{proj.slug}</p>
                          </TableCell>
                          <TableCell className="py-2 text-xs text-muted-foreground">
                            {proj.ownerTeam ?? 'Unassigned'}
                          </TableCell>
                          <TableCell className="py-2 text-right text-xs">
                            {proj.lastScanAt ? (
                              <span className="text-amber-700">
                                {toNumber(proj.daysSinceLastScan)}d ago (
                                {formatDateTime(proj.lastScanAt)})
                              </span>
                            ) : (
                              <Badge variant="outline" className="border-red-200 bg-red-50 text-red-700">
                                Never scanned
                              </Badge>
                            )}
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                )}
              </CardContent>
            </Card>
          </div>

          {/* Row 5: how far the numbers can be trusted, and where packages are used */}
          <div className="grid gap-4 lg:grid-cols-2">
            <Card data-tour="dashboard.assessment">
              <CardHeader>
                <CardTitle className="text-base">Assessment health</CardTitle>
                <CardDescription>
                  Partial, failed or filtered assessments hold findings open instead of closing them.
                </CardDescription>
              </CardHeader>
              <CardContent>
                <AssessmentHealthCard health={data.assessmentHealth} />
              </CardContent>
            </Card>

            <Card data-tour="dashboard.scope">
              <CardHeader>
                <CardTitle className="text-base">Production vs dev &amp; test</CardTitle>
                <CardDescription>Where dependencies and open findings sit, as the Tromba CLI classified them.</CardDescription>
              </CardHeader>
              <CardContent>
                <ScopeBreakdownCard scope={data.scope} />
              </CardContent>
            </Card>
          </div>
        </>
      )}
    </div>
  )
}
