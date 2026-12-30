import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  ArrowDown,
  ArrowUp,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Download,
  ExternalLink,
  Flame,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldOff,
  Sparkles,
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
import { CreateWorkItemsDialog } from '@/features/findings/CreateWorkItemsDialog'
import { LinkedFindingDrawer } from '@/features/findings/LinkedFindingDrawer'
import { RequestSuppressionModal } from '@/features/suppressions/RequestSuppressionModal'
import {
  apiClient,
  downloadAuthenticatedPostReport,
  extractErrorMessage,
  openAuthenticatedPostHtmlReport,
} from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { formatEpss, severityBadgeClass, toNumber } from '@/lib/format'
import { Link } from '@/lib/router'
import { useProjectOptions } from '@/lib/use-project-options'
import { cn } from '@/lib/utils'

type RemediationPackageItem = components['schemas']['RemediationPackageItem']
type RemediationAdvisoryItem = components['schemas']['RemediationAdvisoryItem']
type FindingSeverity = components['schemas']['FindingSeverity']
type FindingListItem = components['schemas']['FindingListItem']
type ProjectCriticalityTier = components['schemas']['ProjectCriticalityTier']

type Props =
  | {
      mode: 'project'
      projectId: string
      projectSlug?: string
      slaIncludesNonProduction?: boolean
    }
  | {
      mode: 'global'
    }

type SortKey = 'rank' | 'priority' | 'package' | 'version' | 'fix' | 'upgrade' | 'projects' | 'sla'

const PAGE_SIZE = 50
const PRIORITY_ORDER: Record<string, number> = { P0: 0, P1: 1, P2: 2, P3: 3 }
const SLA_ORDER: Record<string, number> = { Breached: 0, AtRisk: 1, OnTrack: 2 }

function upgradeBadgeClass(upgradeType: string): string {
  switch (upgradeType) {
    case 'QuickWin':
      return 'border-emerald-200 bg-emerald-50 text-emerald-700'
    case 'MajorUpgrade':
      return 'border-amber-200 bg-amber-50 text-amber-800'
    case 'NoFix':
      return 'border-purple-200 bg-purple-50 text-purple-800'
    default:
      return 'border-sky-200 bg-sky-50 text-sky-700'
  }
}

function slaBadgeClass(slaStatus?: string | null): string {
  switch (slaStatus) {
    case 'Breached':
      return 'border-red-200 bg-red-50 text-red-700'
    case 'AtRisk':
      return 'border-amber-200 bg-amber-50 text-amber-800'
    case 'OnTrack':
      return 'border-emerald-200 bg-emerald-50 text-emerald-700'
    default:
      return 'border-border bg-muted text-muted-foreground'
  }
}

function asSeverity(value: string): FindingSeverity {
  if (value === 'Critical' || value === 'High' || value === 'Medium' || value === 'Low') return value
  return 'Unknown'
}

function toSuppressionModalFinding(
  pkg: RemediationPackageItem,
  adv: RemediationAdvisoryItem,
): FindingListItem {
  return {
    id: adv.findingId,
    projectId: adv.projectId,
    packageId: adv.findingId,
    ecosystem: pkg.ecosystem,
    packageName: pkg.packageName,
    packageVersion: pkg.packageVersion,
    type: 'Vulnerability',
    externalId: adv.externalId,
    severity: asSeverity(adv.severity),
    fixedVersion: adv.fixedVersion ?? null,
    epssScore: adv.epssScore ?? null,
    isKev: adv.isKev,
    status: adv.status as components['schemas']['FindingStatus'],
    firstSeenAt: adv.firstSeenAt,
    lastSeenAt: adv.firstSeenAt,
    workItemId: adv.workItemId ?? null,
    isExcluded: false,
    isUnconfirmed: false,
    isNonProduction: false,
    componentCount: adv.locations.length,
  }
}

export function RemediationPlanView(props: Props) {
  const auth = useAuth()
  const queryClient = useQueryClient()
  const isGlobal = props.mode === 'global'

  // Filters
  const [selectedProjectId, setSelectedProjectId] = useState('')
  const [groupId, setGroupId] = useState('')
  const [tier, setTier] = useState<'' | ProjectCriticalityTier>('')
  const [componentId, setComponentId] = useState('')
  const [classification, setClassification] = useState('')
  const [status, setStatus] = useState<'Open' | 'Suppressed' | 'Resolved' | 'All'>('Open')
  const [severity, setSeverity] = useState<'' | FindingSeverity>('')
  const [upgradeType, setUpgradeType] = useState('')
  const [reachability, setReachability] = useState('')
  const [isKevOnly, setIsKevOnly] = useState(false)
  const [includeDev, setIncludeDev] = useState(true)
  const [includeTest, setIncludeTest] = useState(true)
  const [includeExcluded, setIncludeExcluded] = useState(true)
  const [searchDraft, setSearchDraft] = useState('')
  const [search, setSearch] = useState('')
  const [page, setPage] = useState(1)

  // Queue sort + expand state
  const [sortKey, setSortKey] = useState<SortKey>('rank')
  const [sortDir, setSortDir] = useState<1 | -1>(1)
  const [expandedRanks, setExpandedRanks] = useState<Set<number>>(() => new Set())
  const [copiedRank, setCopiedRank] = useState<number | null>(null)

  // Live Portal action modals
  const [drawerFindingId, setDrawerFindingId] = useState<string | null>(null)
  const [ticketIds, setTicketIds] = useState<string[] | null>(null)
  const [suppressFinding, setSuppressFinding] = useState<FindingListItem | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [actionError, setActionError] = useState<string | null>(null)
  const [busyExport, setBusyExport] = useState<string | null>(null)

  const projectsQuery = useProjectOptions(isGlobal)
  const groupsQuery = useQuery({
    queryKey: ['project-groups'],
    enabled: isGlobal,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/project-groups')
      if (error || !data) throw new Error(extractErrorMessage(error, 'Failed to load groups'))
      return data
    },
  })

  const effectiveProjectId = props.mode === 'project' ? props.projectId : selectedProjectId || undefined

  const queryParams = {
    componentId: componentId || undefined,
    classification: classification || undefined,
    status,
    severity: severity || undefined,
    isKev: isKevOnly ? true : undefined,
    reachability: reachability || undefined,
    upgradeType: upgradeType || undefined,
    includeDev,
    includeTest,
    includeExcluded,
    search: search || undefined,
    page,
    pageSize: PAGE_SIZE,
  }

  const planQuery = useQuery({
    queryKey: [
      'remediation-plan',
      props.mode,
      effectiveProjectId ?? null,
      isGlobal ? groupId : null,
      isGlobal ? tier : null,
      queryParams,
    ],
    queryFn: async () => {
      if (props.mode === 'project') {
        const { data, error } = await apiClient.GET('/api/v1/projects/{projectId}/remediation-plan', {
          params: { path: { projectId: props.projectId }, query: queryParams },
        })
        if (error || !data) {
          throw new Error(extractErrorMessage(error, 'Failed to load remediation plan'))
        }
        return data
      }

      const { data, error } = await apiClient.GET('/api/v1/remediation-plan', {
        params: {
          query: {
            projectId: selectedProjectId || undefined,
            groupId: selectedProjectId ? undefined : groupId || undefined,
            tier: selectedProjectId ? undefined : tier || undefined,
            ...queryParams,
          },
        },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load global remediation plan'))
      }
      return data
    },
  })

  const queueInteractiveSnapshot = useMutation({
    mutationFn: async () => {
      const { data, error } = await apiClient.POST('/api/v1/reports/artifacts', {
        body: {
          reportType: 'technical',
          format: 'interactive-html',
          projectId: effectiveProjectId ?? null,
          groupId: effectiveProjectId ? null : groupId || null,
          tier: effectiveProjectId ? null : tier || null,
          status: status === 'All' ? null : status,
          severity: severity || null,
          isKev: isKevOnly ? true : null,
          includeDev,
          includeTest,
          includeExcluded,
        },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to queue Interactive Report'))
      }
      return data
    },
    onSuccess: (created) => {
      setActionError(null)
      setNotice(`Queued "${created.title}" (Interactive HTML). View or preview it in Reports → History & Snapshots.`)
      void queryClient.invalidateQueries({ queryKey: ['reports', 'artifacts'] })
    },
    onError: (err: Error) => {
      setNotice(null)
      setActionError(err.message)
    },
  })

  const data = planQuery.data
  const items = data?.items ?? []
  const summary = data?.summary
  const totalPackages = toNumber(data?.totalPackages)
  const totalPages = Math.max(1, Math.ceil(totalPackages / PAGE_SIZE))

  const sortedItems = useMemo(() => {
    const copy = [...items]
    copy.sort((a, b) => {
      const diff = (() => {
        switch (sortKey) {
          case 'rank':
            return toNumber(a.rank) - toNumber(b.rank)
          case 'priority':
            return (PRIORITY_ORDER[a.priority] ?? 9) - (PRIORITY_ORDER[b.priority] ?? 9)
          case 'package':
            return a.packageName.localeCompare(b.packageName)
          case 'version':
            return a.packageVersion.localeCompare(b.packageVersion)
          case 'fix':
            return (a.targetFix ?? 'zzz').localeCompare(b.targetFix ?? 'zzz')
          case 'upgrade':
            return a.upgradeLabel.localeCompare(b.upgradeLabel)
          case 'projects':
            return a.projectSlugs.length - b.projectSlugs.length
          case 'sla':
            return (SLA_ORDER[a.slaStatus ?? ''] ?? 9) - (SLA_ORDER[b.slaStatus ?? ''] ?? 9)
        }
      })()
      return diff * sortDir
    })
    return copy
  }, [items, sortKey, sortDir])

  function handleSort(key: SortKey) {
    if (sortKey === key) setSortDir((d) => (d === 1 ? -1 : 1))
    else {
      setSortKey(key)
      setSortDir(1)
    }
  }

  function resetFilters() {
    setSelectedProjectId('')
    setGroupId('')
    setTier('')
    setComponentId('')
    setClassification('')
    setStatus('Open')
    setSeverity('')
    setUpgradeType('')
    setReachability('')
    setIsKevOnly(false)
    setIncludeDev(true)
    setIncludeTest(true)
    setIncludeExcluded(true)
    setSearchDraft('')
    setSearch('')
    setPage(1)
  }

  function toggleCard(rank: number) {
    setExpandedRanks((prev) => {
      const next = new Set(prev)
      if (next.has(rank)) next.delete(rank)
      else next.add(rank)
      return next
    })
  }

  function expandAll() {
    setExpandedRanks(new Set(items.map((i) => toNumber(i.rank))))
  }

  function collapseAll() {
    setExpandedRanks(new Set())
  }

  function jumpToPackage(rank: number) {
    setExpandedRanks((prev) => new Set(prev).add(rank))
    window.requestAnimationFrame(() => {
      document.getElementById(`remediation-pkg-${rank}`)?.scrollIntoView({ behavior: 'smooth', block: 'start' })
    })
  }

  async function copyCommands(rank: number, cmds: string[]) {
    try {
      await navigator.clipboard.writeText(cmds.join('\n'))
      setCopiedRank(rank)
      window.setTimeout(() => setCopiedRank((curr) => (curr === rank ? null : curr)), 1800)
    } catch {
      setActionError('Could not copy commands to clipboard.')
    }
  }

  async function handleSingleProjectInteractiveExport(preview: boolean) {
    if (!effectiveProjectId) return
    setBusyExport(preview ? 'preview' : 'download')
    setActionError(null)
    setNotice(null)
    const body = {
      reportType: 'technical',
      format: 'interactive-html',
      projectId: effectiveProjectId,
      status: status === 'All' ? null : status,
      severity: severity || null,
      isKev: isKevOnly ? true : null,
      includeDev,
      includeTest,
      includeExcluded,
    }
    try {
      if (preview) {
        await openAuthenticatedPostHtmlReport('/api/v1/reports/export', body)
        setNotice('Opened Interactive Report in a new tab.')
      } else {
        const slug = props.mode === 'project' ? props.projectSlug ?? 'project' : 'project'
        const stamp = new Date().toISOString().slice(0, 10)
        await downloadAuthenticatedPostReport(
          '/api/v1/reports/export',
          body,
          `${slug}-technical-${stamp}.interactive.html`,
        )
        setNotice('Downloaded Interactive Report (.interactive.html).')
      }
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Interactive Report export failed')
    } finally {
      setBusyExport(null)
    }
  }

  function invalidatePlans() {
    void queryClient.invalidateQueries({ queryKey: ['remediation-plan'] })
    void queryClient.invalidateQueries({ queryKey: ['global-findings'] })
    if (props.mode === 'project') {
      void queryClient.invalidateQueries({ queryKey: ['project', props.projectId] })
    }
  }

  const kpiCards = [
    {
      label: 'Critical',
      value: toNumber(summary?.criticalPackages),
      tone: 'border-red-200 bg-red-50/60 text-red-700',
      active: severity === 'Critical' && !isKevOnly && !upgradeType,
      onClick: () => {
        setIsKevOnly(false)
        setUpgradeType('')
        setSeverity((s) => (s === 'Critical' ? '' : 'Critical'))
        setPage(1)
      },
    },
    {
      label: 'High',
      value: toNumber(summary?.highPackages),
      tone: 'border-orange-200 bg-orange-50/60 text-orange-700',
      active: severity === 'High' && !isKevOnly && !upgradeType,
      onClick: () => {
        setIsKevOnly(false)
        setUpgradeType('')
        setSeverity((s) => (s === 'High' ? '' : 'High'))
        setPage(1)
      },
    },
    {
      label: 'CISA KEV',
      value: toNumber(summary?.kevPackages),
      tone: 'border-rose-300 bg-rose-50/70 text-rose-800',
      active: isKevOnly,
      onClick: () => {
        setSeverity('')
        setUpgradeType('')
        setIsKevOnly((k) => !k)
        setPage(1)
      },
    },
    {
      label: 'Quick Wins',
      value: toNumber(summary?.quickWins),
      tone: 'border-emerald-200 bg-emerald-50/60 text-emerald-700',
      active: upgradeType === 'QuickWin',
      onClick: () => {
        setSeverity('')
        setIsKevOnly(false)
        setUpgradeType((u) => (u === 'QuickWin' ? '' : 'QuickWin'))
        setPage(1)
      },
    },
    {
      label: 'Major Upgrades',
      value: toNumber(summary?.majorUpgrades),
      tone: 'border-sky-200 bg-sky-50/60 text-sky-700',
      active: upgradeType === 'MajorUpgrade',
      onClick: () => {
        setSeverity('')
        setIsKevOnly(false)
        setUpgradeType((u) => (u === 'MajorUpgrade' ? '' : 'MajorUpgrade'))
        setPage(1)
      },
    },
    {
      label: 'No Fix',
      value: toNumber(summary?.noFix),
      tone: 'border-purple-200 bg-purple-50/60 text-purple-800',
      active: upgradeType === 'NoFix',
      onClick: () => {
        setSeverity('')
        setIsKevOnly(false)
        setUpgradeType((u) => (u === 'NoFix' ? '' : 'NoFix'))
        setPage(1)
      },
    },
    {
      label: 'Overdue SLA',
      value: toNumber(summary?.overdueSlaPackages),
      tone: 'border-amber-200 bg-amber-50/60 text-amber-800',
      active: false,
      onClick: null,
    },
    {
      label: 'Packages',
      value: toNumber(summary?.totalPackages),
      tone: 'border-border bg-muted/40 text-foreground',
      active: !severity && !isKevOnly && !upgradeType,
      onClick: () => {
        setSeverity('')
        setIsKevOnly(false)
        setUpgradeType('')
        setPage(1)
      },
    },
  ]

  return (
    <div className="space-y-5">
      <Card>
        <CardHeader className="space-y-3">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <CardTitle className="flex items-center gap-2 text-base">
                <Wrench className="h-4 w-4 text-primary" />
                {isGlobal ? 'Portfolio Remediation Plan' : 'Interactive Remediation Plan'}
              </CardTitle>
              <CardDescription>
                Package-grouped remediation queue ranked by risk (P0–P3 · KEV → Severity → CVSS → EPSS → Reachability)
                with component attribution, <code className="font-mono">Introduced By</code> chains, and direct Portal actions.
              </CardDescription>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {effectiveProjectId ? (
                <>
                  <Button
                    type="button"
                    size="sm"
                    variant="default"
                    disabled={busyExport !== null}
                    onClick={() => void handleSingleProjectInteractiveExport(true)}
                  >
                    <ExternalLink className="mr-1.5 h-3.5 w-3.5" />
                    Preview Interactive Report
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={busyExport !== null}
                    onClick={() => void handleSingleProjectInteractiveExport(false)}
                  >
                    <Download className="mr-1.5 h-3.5 w-3.5" />
                    Download HTML
                  </Button>
                </>
              ) : (
                <Button
                  type="button"
                  size="sm"
                  variant="default"
                  disabled={queueInteractiveSnapshot.isPending}
                  onClick={() => queueInteractiveSnapshot.mutate()}
                >
                  <Sparkles className="mr-1.5 h-3.5 w-3.5" />
                  {queueInteractiveSnapshot.isPending ? 'Queueing…' : 'Export Interactive Report'}
                </Button>
              )}
              <Button type="button" size="sm" variant="outline" onClick={() => void planQuery.refetch()}>
                <RefreshCw className="h-3.5 w-3.5" />
              </Button>
            </div>
          </div>

          {/* Clickable KPI Strip */}
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-4 lg:grid-cols-8">
            {kpiCards.map((k) => {
              const clickable = k.onClick !== null
              return (
                <button
                  key={k.label}
                  type="button"
                  disabled={!clickable}
                  onClick={k.onClick ?? undefined}
                  className={cn(
                    'rounded-lg border px-3 py-2 text-center transition-all',
                    k.tone,
                    clickable ? 'cursor-pointer hover:shadow-xs' : 'cursor-default opacity-90',
                    k.active && 'ring-2 ring-primary ring-offset-1',
                  )}
                >
                  <div className="text-[10px] font-semibold uppercase tracking-wider opacity-80">{k.label}</div>
                  <div className="mt-0.5 text-lg font-bold">{k.value}</div>
                </button>
              )
            })}
          </div>

          {/* Filter Toolbar */}
          <div className="space-y-3 rounded-lg border bg-muted/20 p-3">
            <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-6">
              <form
                className="flex gap-1.5 sm:col-span-2"
                onSubmit={(e) => {
                  e.preventDefault()
                  setSearch(searchDraft.trim())
                  setPage(1)
                }}
              >
                <div className="relative flex-1">
                  <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-muted-foreground" />
                  <Input
                    value={searchDraft}
                    onChange={(e) => setSearchDraft(e.target.value)}
                    placeholder="Search package, CVE/GHSA, component, summary…"
                    className="h-8 pl-8 text-xs"
                  />
                </div>
                <Button type="submit" size="sm" variant="secondary" className="h-8 text-xs">
                  Apply
                </Button>
              </form>

              {isGlobal && (
                <>
                  <Select
                    aria-label="Filter by project"
                    value={selectedProjectId}
                    onChange={(e) => {
                      setSelectedProjectId(e.target.value)
                      setComponentId('')
                      setPage(1)
                    }}
                    className="h-8 text-xs"
                  >
                    <option value="">All projects</option>
                    {(projectsQuery.data ?? []).map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.name} ({p.slug})
                      </option>
                    ))}
                  </Select>
                  {!selectedProjectId && (
                    <Select
                      aria-label="Filter by product group"
                      value={groupId}
                      onChange={(e) => {
                        setGroupId(e.target.value)
                        setPage(1)
                      }}
                      className="h-8 text-xs"
                    >
                      <option value="">All groups</option>
                      {(groupsQuery.data ?? []).map((g) => (
                        <option key={g.id} value={g.id}>
                          {g.name}
                        </option>
                      ))}
                    </Select>
                  )}
                </>
              )}

              {data && data.facets.components.length > 0 && (
                <Select
                  aria-label="Filter by component"
                  value={componentId}
                  onChange={(e) => {
                    setComponentId(e.target.value)
                    setPage(1)
                  }}
                  className="h-8 text-xs"
                >
                  <option value="">All components ({data.facets.components.length})</option>
                  {data.facets.components.map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.path} ({c.classification})
                    </option>
                  ))}
                </Select>
              )}

              <Select
                aria-label="Filter by component classification"
                value={classification}
                onChange={(e) => {
                  setClassification(e.target.value)
                  setPage(1)
                }}
                className="h-8 text-xs"
              >
                <option value="">All classifications</option>
                <option value="Production">Production</option>
                <option value="Test">Test</option>
                <option value="DevOnly">DevOnly</option>
              </Select>

              <Select
                aria-label="Filter by severity"
                value={severity}
                onChange={(e) => {
                  setSeverity(e.target.value as '' | FindingSeverity)
                  setPage(1)
                }}
                className="h-8 text-xs"
              >
                <option value="">All severities</option>
                <option value="Critical">Critical</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
                <option value="Unknown">Unknown</option>
              </Select>

              <Select
                aria-label="Filter by upgrade type"
                value={upgradeType}
                onChange={(e) => {
                  setUpgradeType(e.target.value)
                  setPage(1)
                }}
                className="h-8 text-xs"
              >
                <option value="">All upgrade types</option>
                <option value="QuickWin">Quick win</option>
                <option value="MajorUpgrade">Major upgrade</option>
                <option value="Upgrade">Upgrade</option>
                <option value="NoFix">No fix</option>
              </Select>

              <Select
                aria-label="Filter by reachability"
                value={reachability}
                onChange={(e) => {
                  setReachability(e.target.value)
                  setPage(1)
                }}
                className="h-8 text-xs"
              >
                <option value="">All reachability</option>
                <option value="reachable">Reachable</option>
                <option value="unknown">Unknown</option>
                <option value="unreachable">Unreachable</option>
              </Select>

              <Select
                aria-label="Filter by finding status"
                value={status}
                onChange={(e) => {
                  setStatus(e.target.value as 'Open' | 'Suppressed' | 'Resolved' | 'All')
                  setPage(1)
                }}
                className="h-8 text-xs"
              >
                <option value="Open">Open findings</option>
                <option value="Suppressed">Suppressed</option>
                <option value="Resolved">Resolved</option>
                <option value="All">All statuses</option>
              </Select>

              {isGlobal && !selectedProjectId && (
                <Select
                  aria-label="Filter by criticality tier"
                  value={tier}
                  onChange={(e) => {
                    setTier(e.target.value as '' | ProjectCriticalityTier)
                    setPage(1)
                  }}
                  className="h-8 text-xs"
                >
                  <option value="">All tiers</option>
                  <option value="Tier1">Tier 1 · Critical</option>
                  <option value="Tier2">Tier 2 · Prod</option>
                  <option value="Tier3">Tier 3 · Internal</option>
                  <option value="Experimental">Experimental</option>
                </Select>
              )}
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 border-t pt-2.5 text-xs">
              <div className="flex flex-wrap items-center gap-3">
                <label className="inline-flex cursor-pointer items-center gap-1.5">
                  <input
                    type="checkbox"
                    checked={isKevOnly}
                    onChange={(e) => {
                      setIsKevOnly(e.target.checked)
                      setPage(1)
                    }}
                    className="h-3.5 w-3.5 accent-primary"
                  />
                  <span>CISA KEV only</span>
                </label>
                <label className="inline-flex cursor-pointer items-center gap-1.5">
                  <input
                    type="checkbox"
                    checked={includeDev}
                    onChange={(e) => {
                      setIncludeDev(e.target.checked)
                      setPage(1)
                    }}
                    className="h-3.5 w-3.5 accent-primary"
                  />
                  <span>Include dev</span>
                </label>
                <label className="inline-flex cursor-pointer items-center gap-1.5">
                  <input
                    type="checkbox"
                    checked={includeTest}
                    onChange={(e) => {
                      setIncludeTest(e.target.checked)
                      setPage(1)
                    }}
                    className="h-3.5 w-3.5 accent-primary"
                  />
                  <span>Include test</span>
                </label>
                <label className="inline-flex cursor-pointer items-center gap-1.5">
                  <input
                    type="checkbox"
                    checked={includeExcluded}
                    onChange={(e) => {
                      setIncludeExcluded(e.target.checked)
                      setPage(1)
                    }}
                    className="h-3.5 w-3.5 accent-primary"
                  />
                  <span>Include excluded</span>
                </label>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                <Button type="button" size="sm" variant="ghost" className="h-7 text-xs" onClick={resetFilters}>
                  Clear filters
                </Button>
                <Button type="button" size="sm" variant="outline" className="h-7 text-xs" onClick={expandAll}>
                  Expand all
                </Button>
                <Button type="button" size="sm" variant="outline" className="h-7 text-xs" onClick={collapseAll}>
                  Collapse all
                </Button>
              </div>
            </div>
          </div>

          {notice && (
            <div role="status" className="flex items-center justify-between gap-2 rounded-md border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-800">
              <span>{notice}</span>
              {isGlobal && (
                <Link to="/reports" className="font-semibold underline underline-offset-2">
                  Open Reports
                </Link>
              )}
            </div>
          )}
          {actionError && (
            <div role="alert" className="rounded-md border border-destructive/30 bg-destructive/5 px-3 py-2 text-xs text-destructive">
              {actionError}
            </div>
          )}
        </CardHeader>

        <CardContent className="space-y-6">
          {planQuery.isPending && (
            <p className="py-10 text-center text-sm text-muted-foreground">Building remediation plan…</p>
          )}

          {planQuery.isError && (
            <div role="alert" className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-destructive/30 bg-destructive/5 p-4 text-sm text-destructive">
              <span>{planQuery.error instanceof Error ? planQuery.error.message : 'Could not load remediation plan.'}</span>
              <Button type="button" size="sm" variant="outline" onClick={() => void planQuery.refetch()}>
                Retry
              </Button>
            </div>
          )}

          {planQuery.isSuccess && items.length === 0 && (
            <div className="rounded-md border bg-muted/20 py-10 text-center text-sm text-muted-foreground">
              No actionable vulnerabilities match the current filters.
            </div>
          )}

          {planQuery.isSuccess && items.length > 0 && (
            <>
              {/* Sortable Remediation Queue */}
              <div className="space-y-2">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                  Remediation Queue ({totalPackages} package{totalPackages === 1 ? '' : 's'} · {toNumber(summary?.totalFindings)} finding{toNumber(summary?.totalFindings) === 1 ? '' : 's'})
                </h3>
                <div className="rounded-md border">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        {(
                          [
                            ['rank', '#'],
                            ['priority', 'Priority'],
                            ['package', 'Package'],
                            ['version', 'Version'],
                            ['fix', 'Target Fix'],
                            ['upgrade', 'Upgrade'],
                            ['projects', 'Scope'],
                            ['sla', 'SLA'],
                          ] as Array<[SortKey, string]>
                        ).map(([key, label]) => (
                          <TableHead key={key}>
                            <button
                              type="button"
                              onClick={() => handleSort(key)}
                              className="inline-flex items-center gap-1 text-xs font-semibold uppercase tracking-wider hover:text-foreground"
                            >
                              {label}
                              {sortKey === key &&
                                (sortDir === 1 ? (
                                  <ArrowUp className="h-3 w-3" />
                                ) : (
                                  <ArrowDown className="h-3 w-3" />
                                ))}
                            </button>
                          </TableHead>
                        ))}
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {sortedItems.map((pkg) => {
                        const rank = toNumber(pkg.rank)
                        const compCount = pkg.locations.filter((l) => l.path.length > 0).length
                        return (
                          <TableRow key={`${pkg.ecosystem}:${pkg.packageName}:${pkg.packageVersion}`}>
                            <TableCell className="font-mono text-xs text-muted-foreground">{rank}</TableCell>
                            <TableCell>
                              <div className="flex flex-wrap items-center gap-1">
                                <Badge variant="outline" className={severityBadgeClass(asSeverity(pkg.maxSeverity))}>
                                  {pkg.priority} · {pkg.maxSeverity}
                                  {pkg.maxCvssScore != null ? ` ${toNumber(pkg.maxCvssScore).toFixed(1)}` : ''}
                                </Badge>
                                {pkg.hasKev && (
                                  <Badge variant="destructive" className="gap-0.5 text-[10px]">
                                    <Flame className="h-2.5 w-2.5" />
                                    KEV
                                  </Badge>
                                )}
                              </div>
                            </TableCell>
                            <TableCell>
                              <button
                                type="button"
                                onClick={() => jumpToPackage(rank)}
                                className="text-left font-semibold text-primary hover:underline"
                              >
                                {pkg.packageName}
                              </button>
                              <div className="text-[11px] text-muted-foreground">
                                {pkg.ecosystem} · {pkg.isDirect ? 'direct' : 'transitive'}
                              </div>
                            </TableCell>
                            <TableCell className="font-mono text-xs">{pkg.packageVersion}</TableCell>
                            <TableCell className="font-mono text-xs">
                              {pkg.targetFix ? (
                                <span className="rounded bg-emerald-50 px-1.5 py-0.5 font-semibold text-emerald-700">
                                  &gt;= {pkg.targetFix}
                                </span>
                              ) : (
                                <span className="text-destructive">No fix</span>
                              )}
                            </TableCell>
                            <TableCell>
                              <Badge variant="outline" className={upgradeBadgeClass(pkg.upgradeType)}>
                                {pkg.upgradeLabel}
                              </Badge>
                            </TableCell>
                            <TableCell className="text-xs text-muted-foreground">
                              {pkg.projectSlugs.length} proj{pkg.projectSlugs.length === 1 ? '' : 's'}
                              {compCount > 0 ? ` · ${compCount} comp${compCount === 1 ? '' : 's'}` : ''}
                            </TableCell>
                            <TableCell>
                              {pkg.slaStatus ? (
                                <Badge variant="outline" className={slaBadgeClass(pkg.slaStatus)}>
                                  {pkg.slaStatus}
                                </Badge>
                              ) : (
                                <span className="text-xs text-muted-foreground">—</span>
                              )}
                            </TableCell>
                          </TableRow>
                        )
                      })}
                    </TableBody>
                  </Table>
                </div>
              </div>

              {/* Expandable Remediation Details Cards */}
              <div className="space-y-3">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                  Remediation Details ({sortedItems.length} shown)
                </h3>
                {sortedItems.map((pkg) => {
                  const rank = toNumber(pkg.rank)
                  const isOpen = expandedRanks.has(rank)
                  const unticketedOpenIds = pkg.advisories
                    .filter((a) => a.status === 'Open' && !a.workItemId)
                    .map((a) => a.findingId)

                  return (
                    <div
                      key={`${pkg.ecosystem}:${pkg.packageName}:${pkg.packageVersion}`}
                      id={`remediation-pkg-${rank}`}
                      className="scroll-mt-6 overflow-hidden rounded-lg border bg-card"
                    >
                      <button
                        type="button"
                        onClick={() => toggleCard(rank)}
                        className="flex w-full items-start justify-between gap-3 bg-muted/30 px-4 py-3 text-left transition-colors hover:bg-muted/50"
                      >
                        <div className="min-w-0 flex-1 space-y-1.5">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="rounded bg-foreground px-1.5 py-0.5 font-mono text-[11px] font-bold text-background">
                              #{rank}
                            </span>
                            <Badge variant="outline" className={severityBadgeClass(asSeverity(pkg.maxSeverity))}>
                              {pkg.priority} · {pkg.maxSeverity}
                              {pkg.maxCvssScore != null ? ` ${toNumber(pkg.maxCvssScore).toFixed(1)}` : ''}
                            </Badge>
                            {pkg.hasKev && (
                              <Badge variant="destructive" className="gap-0.5 text-[10px]">
                                <Flame className="h-2.5 w-2.5" />
                                CISA KEV
                              </Badge>
                            )}
                            {pkg.maxEpssScore != null && (
                              <Badge variant="secondary" className="font-mono text-[10px]">
                                EPSS {formatEpss(pkg.maxEpssScore)}
                              </Badge>
                            )}
                            {pkg.reachability !== 'unknown' && (
                              <Badge
                                variant="outline"
                                className={
                                  pkg.reachability === 'reachable'
                                    ? 'border-red-200 bg-red-50 text-red-700'
                                    : 'border-emerald-200 bg-emerald-50 text-emerald-700'
                                }
                              >
                                {pkg.reachability}
                              </Badge>
                            )}
                            <Badge variant="outline" className={upgradeBadgeClass(pkg.upgradeType)}>
                              {pkg.upgradeLabel}
                            </Badge>
                            {pkg.slaStatus && (
                              <Badge variant="outline" className={slaBadgeClass(pkg.slaStatus)}>
                                SLA {pkg.slaStatus}
                              </Badge>
                            )}
                            {pkg.healthSignals.map((sig) => (
                              <Badge key={sig} variant="outline" className="border-amber-300 bg-amber-50 text-amber-800">
                                {sig}
                              </Badge>
                            ))}
                          </div>
                          <div className="flex flex-wrap items-center gap-2 text-sm">
                            <span className="font-bold">{pkg.packageName}</span>
                            <span className="text-xs text-muted-foreground">
                              ({pkg.ecosystem} · {pkg.isDirect ? 'direct' : 'transitive'} · {pkg.dependencyScope}
                              {pkg.packageLicense ? ` · ${pkg.packageLicense}` : ''})
                            </span>
                            <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">{pkg.packageVersion}</code>
                            <span className="text-muted-foreground">→</span>
                            {pkg.targetFix ? (
                              <code className="rounded bg-emerald-50 px-1.5 py-0.5 font-mono text-xs font-semibold text-emerald-700">
                                &gt;= {pkg.targetFix}
                              </code>
                            ) : (
                              <span className="text-xs font-semibold text-destructive">No published fix</span>
                            )}
                          </div>
                        </div>
                        <span className="mt-1 shrink-0 text-muted-foreground">
                          {isOpen ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
                        </span>
                      </button>

                      {isOpen && (
                        <div className="space-y-4 border-t p-4 text-xs">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="space-y-1">
                              <div>
                                <span className="font-semibold">Impact: </span>
                                {toNumber(pkg.advisoryCount)} advisory{toNumber(pkg.advisoryCount) === 1 ? '' : 's'}
                                {' · '}
                                <span className="font-semibold">Projects: </span>
                                {pkg.projectSlugs.join(', ')}
                              </div>
                              {pkg.guidance && (
                                <div className="text-muted-foreground">
                                  <span className="font-semibold text-foreground">Action: </span>
                                  {pkg.guidance}
                                </div>
                              )}
                            </div>
                            {unticketedOpenIds.length > 0 && (
                              <Button
                                type="button"
                                size="sm"
                                variant="outline"
                                className="h-7 text-xs"
                                onClick={() => setTicketIds(unticketedOpenIds)}
                              >
                                <Ticket className="mr-1.5 h-3.5 w-3.5" />
                                Create Ticket ({unticketedOpenIds.length})
                              </Button>
                            )}
                          </div>

                          {pkg.dependencyPaths.length > 0 && (
                            <div className="space-y-1">
                              <p className="font-semibold">Introduced By</p>
                              <ul className="space-y-1 pl-4">
                                {pkg.dependencyPaths.map((chain, idx) => (
                                  <li key={idx} className="list-disc font-mono text-[11px] text-muted-foreground">
                                    {chain.join(' → ')}
                                  </li>
                                ))}
                              </ul>
                            </div>
                          )}

                          {pkg.fixCommands.length > 0 && (
                            <div className="relative">
                              <pre className="overflow-x-auto rounded-md bg-slate-950 p-3 pr-20 font-mono text-[11px] text-slate-100">
                                {pkg.fixCommands.join('\n')}
                              </pre>
                              <Button
                                type="button"
                                size="sm"
                                variant="secondary"
                                className="absolute right-2 top-2 h-6 px-2 text-[11px]"
                                onClick={() => void copyCommands(rank, pkg.fixCommands)}
                              >
                                {copiedRank === rank ? (
                                  <>
                                    <Check className="mr-1 h-3 w-3" />
                                    Copied
                                  </>
                                ) : (
                                  <>
                                    <Copy className="mr-1 h-3 w-3" />
                                    Copy
                                  </>
                                )}
                              </Button>
                            </div>
                          )}

                          {/* Advisories & Locations */}
                          <div className="space-y-2 border-t pt-3">
                            <p className="font-semibold">
                              Advisories &amp; Locations ({pkg.advisories.length} finding
                              {pkg.advisories.length === 1 ? '' : 's'})
                            </p>
                            <div className="divide-y rounded-md border">
                              {pkg.advisories.map((adv) => (
                                <div key={adv.findingId} className="space-y-1.5 p-3">
                                  <div className="flex flex-wrap items-start justify-between gap-2">
                                    <div className="flex flex-wrap items-center gap-1.5">
                                      <Badge variant="outline" className={severityBadgeClass(asSeverity(adv.severity))}>
                                        {adv.severity}
                                      </Badge>
                                      {adv.cvssScore != null && (
                                        <Badge variant="secondary" className="font-mono text-[10px]">
                                          CVSS {toNumber(adv.cvssScore).toFixed(1)}
                                        </Badge>
                                      )}
                                      {adv.isKev && (
                                        <Badge variant="destructive" className="text-[10px]">
                                          KEV
                                        </Badge>
                                      )}
                                      <span className="font-mono font-semibold">{adv.externalId}</span>
                                      {adv.aliases.length > 0 && (
                                        <span className="font-mono text-[11px] text-muted-foreground">
                                          / {adv.aliases.join(' / ')}
                                        </span>
                                      )}
                                      <Badge variant="outline" className="text-[10px]">
                                        {adv.vexKind ? `${adv.vexKind} (${adv.status})` : adv.status}
                                      </Badge>
                                      {adv.workItemId && (
                                        <Badge variant="secondary" className="font-mono text-[10px]">
                                          #{adv.workItemId}
                                        </Badge>
                                      )}
                                      {adv.links.map((lk) => (
                                        <a
                                          key={lk.url}
                                          href={lk.url}
                                          target="_blank"
                                          rel="noopener noreferrer"
                                          className="inline-flex items-center gap-0.5 rounded border border-sky-200 bg-sky-50 px-1.5 py-0.5 text-[10px] font-semibold text-sky-700 hover:bg-sky-100"
                                        >
                                          {lk.source}
                                          <ExternalLink className="h-2.5 w-2.5" />
                                        </a>
                                      ))}
                                    </div>

                                    <div className="flex flex-wrap items-center gap-1">
                                      <Button
                                        type="button"
                                        size="sm"
                                        variant="ghost"
                                        className="h-7 px-2 text-xs"
                                        onClick={() => setDrawerFindingId(adv.findingId)}
                                      >
                                        <ShieldAlert className="mr-1 h-3 w-3" />
                                        Details
                                      </Button>
                                      {adv.status === 'Open' && !adv.workItemId && (
                                        <Button
                                          type="button"
                                          size="sm"
                                          variant="ghost"
                                          className="h-7 px-2 text-xs"
                                          onClick={() => setTicketIds([adv.findingId])}
                                        >
                                          <Ticket className="mr-1 h-3 w-3" />
                                          Ticket
                                        </Button>
                                      )}
                                      {adv.status === 'Open' && (
                                        <Button
                                          type="button"
                                          size="sm"
                                          variant="ghost"
                                          className="h-7 px-2 text-xs"
                                          onClick={() => setSuppressFinding(toSuppressionModalFinding(pkg, adv))}
                                        >
                                          <ShieldOff className="mr-1 h-3 w-3" />
                                          Suppress
                                        </Button>
                                      )}
                                    </div>
                                  </div>

                                  {adv.summary && <p className="text-foreground/90">{adv.summary}</p>}
                                  {adv.vexJustification && (
                                    <p className="text-amber-800">
                                      VEX justification: {adv.vexJustification}
                                    </p>
                                  )}
                                  {adv.locations.length > 0 && (
                                    <div className="flex flex-wrap gap-1.5 pt-0.5">
                                      {adv.locations.map((loc, idx) => (
                                        <span
                                          key={`${loc.projectSlug}-${loc.path}-${idx}`}
                                          className="rounded border bg-muted/40 px-2 py-0.5 font-mono text-[11px] text-muted-foreground"
                                        >
                                          {isGlobal ? `${loc.projectSlug} · ` : ''}
                                          {loc.path || '(unattributed)'} · {loc.isDirect ? 'direct' : 'transitive'} ·{' '}
                                          {loc.classification}
                                        </span>
                                      ))}
                                    </div>
                                  )}
                                </div>
                              ))}
                            </div>
                          </div>
                        </div>
                      )}
                    </div>
                  )
                })}
              </div>

              {totalPages > 1 && (
                <div className="flex items-center justify-between border-t pt-3 text-xs text-muted-foreground">
                  <span>
                    Page {page} of {totalPages} ({totalPackages} packages)
                  </span>
                  <div className="flex gap-2">
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      disabled={page <= 1}
                      onClick={() => setPage((p) => Math.max(1, p - 1))}
                    >
                      Previous
                    </Button>
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      disabled={page >= totalPages}
                      onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                    >
                      Next
                    </Button>
                  </div>
                </div>
              )}

              {data?.hasNvdRatings && data.nvdNotice && (
                <p className="border-t pt-3 text-[11px] text-muted-foreground">{data.nvdNotice}</p>
              )}
            </>
          )}
        </CardContent>
      </Card>

      {drawerFindingId && (
        <LinkedFindingDrawer
          id={drawerFindingId}
          slaIncludesNonProduction={props.mode === 'project' ? props.slaIncludesNonProduction : undefined}
          onClose={() => setDrawerFindingId(null)}
          onTicket={(finding) => {
            setDrawerFindingId(null)
            setTicketIds([finding.id])
          }}
          onSuppress={(finding) => {
            setDrawerFindingId(null)
            setSuppressFinding(finding)
          }}
        />
      )}

      {ticketIds && (
        <CreateWorkItemsDialog
          findingIds={ticketIds}
          onClose={() => setTicketIds(null)}
          onDone={(result) => {
            setTicketIds(null)
            setNotice(result.notice)
            setActionError(result.error)
            invalidatePlans()
          }}
        />
      )}

      <RequestSuppressionModal
        finding={suppressFinding}
        onClose={() => setSuppressFinding(null)}
        onSubmitted={(msg) => {
          setActionError(null)
          setNotice(msg)
          invalidatePlans()
        }}
      />

      {!auth.isAnyAuditor && isGlobal && null}
    </div>
  )
}
