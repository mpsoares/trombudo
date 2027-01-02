import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Archive,
  Bug,
  Download,
  ExternalLink,
  FileCode2,
  FileSpreadsheet,
  FileText,
  History,
  Lock,
  Printer,
  Scale,
  ShieldCheck,
  Sparkles,
} from 'lucide-react'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { useCompanyProfile } from '@/features/admin/company-profile'
import { ExecutiveDigestCard } from '@/features/integrations/ExecutiveDigestCard'
import { ReportsHistoryTab } from '@/features/reports/ReportsHistoryTab'
import { ProjectLookupError, useProjectOptions } from '@/lib/use-project-options'
import {
  apiClient,
  downloadAuthenticatedPostReport,
  downloadAuthenticatedReport,
  extractErrorMessage,
  openAuthenticatedHtmlReport,
  openAuthenticatedPostHtmlReport,
} from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { Link } from '@/lib/router'
import { toNumber } from '@/lib/format'
import { cn } from '@/lib/utils'

type FindingSeverity = components['schemas']['FindingSeverity']
type FindingStatus = components['schemas']['FindingStatus']
type ProjectCriticalityTier = components['schemas']['ProjectCriticalityTier']
type SuppressionStatus = components['schemas']['SuppressionStatus']
type GenerateReportRequest = components['schemas']['GenerateReportRequest']

type ReportTab = 'executive' | 'technical' | 'license' | 'sbom' | 'history'

function buildQuery(params: Record<string, string | number | boolean | undefined>): string {
  const qs = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== '') {
      qs.set(k, String(v))
    }
  }
  const s = qs.toString()
  return s ? `?${s}` : ''
}

export function ReportsCenterPage() {
  const auth = useAuth()
  const company = useCompanyProfile()
  const companyMissing = company.data !== undefined && !company.data.name
  const queryClient = useQueryClient()

  const [activeTab, setActiveTab] = useState<ReportTab>(auth.isAnyAuditor ? 'executive' : 'technical')
  const [busyAction, setBusyAction] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  // 1. Executive Summary filters
  const [execDays, setExecDays] = useState<30 | 90 | 180>(30)
  const [execGroupId, setExecGroupId] = useState('')
  const [execTier, setExecTier] = useState<'' | ProjectCriticalityTier>('')
  const [execTeam, setExecTeam] = useState('')

  // 2. Technical / Vulnerabilities (CLI Parity) filters
  const [techProjectId, setTechProjectId] = useState('')
  const [techGroupId, setTechGroupId] = useState('')
  const [techTier, setTechTier] = useState<'' | ProjectCriticalityTier>('')
  const [techStatus, setTechStatus] = useState<'' | FindingStatus>('Open')
  const [techSeverity, setTechSeverity] = useState<'' | FindingSeverity>('')
  const [techKevOnly, setTechKevOnly] = useState(false)
  const [techIncludeDev, setTechIncludeDev] = useState(true)
  const [techIncludeTest, setTechIncludeTest] = useState(true)
  const [techIncludeExcluded, setTechIncludeExcluded] = useState(true)

  // 3. License & Compliance filters
  const [licProjectId, setLicProjectId] = useState('')
  const [licGroupId, setLicGroupId] = useState('')
  const [regStatus, setRegStatus] = useState<'' | SuppressionStatus>('')

  // 3b. Decision register filters (license area only)
  const [decTypes, setDecTypes] = useState({
    PackageDecision: true,
    LicensePolicy: true,
    IdentificationRule: true,
  })
  const [decState, setDecState] = useState<'All' | 'InForce' | 'Ended'>('All')
  const [decProjectId, setDecProjectId] = useState('')
  const [decFrom, setDecFrom] = useState('')
  const [decTo, setDecTo] = useState('')

  // 4. SBOM & Interop selection
  const [sbomProjectId, setSbomProjectId] = useState('')

  const groupsQuery = useQuery({
    queryKey: ['project-groups'],
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/project-groups')
      if (error || !data) throw new Error(extractErrorMessage(error, 'Failed to load groups'))
      return data
    },
  })

  const projectsQuery = useProjectOptions()

  const projects = projectsQuery.data ?? []
  const projectPlaceholder = projectsQuery.isPending ? 'Loading projects…'
    : projectsQuery.isError ? 'Projects unavailable' : 'No projects available'

  useEffect(() => {
    if (projects.length === 0) return
    if (!sbomProjectId) setSbomProjectId(projects[0].id)
    if (!techProjectId && !auth.isAnyAuditor) setTechProjectId(projects[0].id)
  }, [projects, sbomProjectId, techProjectId, auth.isAnyAuditor])

  const queueArtifactMutation = useMutation({
    mutationFn: async (body: GenerateReportRequest) => {
      const { data, error } = await apiClient.POST('/api/v1/reports/artifacts', { body })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to queue report artifact'))
      }
      return data
    },
    onSuccess: (created) => {
      setErrorMsg(null)
      setNotice(`Queued "${created.title}" (${created.format.toUpperCase()}). Track progress in History & Snapshots.`)
      void queryClient.invalidateQueries({ queryKey: ['reports', 'artifacts'] })
      setActiveTab('history')
    },
    onError: (err: Error) => {
      setNotice(null)
      setErrorMsg(err.message)
    },
  })

  async function runExport(actionKey: string, task: () => Promise<void>, successMessage: string) {
    setBusyAction(actionKey)
    setErrorMsg(null)
    setNotice(null)
    try {
      await task()
      setNotice(successMessage)
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Export failed')
    } finally {
      setBusyAction(null)
    }
  }

  const dateStamp = new Date().toISOString().slice(0, 10)
  const selectedSbomProject = projects.find((p) => p.id === sbomProjectId)
  const selectedTechProject = projects.find((p) => p.id === techProjectId)
  const selectedLicProject = projects.find((p) => p.id === licProjectId)
  const missingTechProject = !!techProjectId && !selectedTechProject
  const missingLicProject = !!licProjectId && !selectedLicProject
  const missingDecProject = !!decProjectId && !projects.some((p) => p.id === decProjectId)
  const missingGroup = (id: string) => !!id && !groupsQuery.data?.some((group) => group.id === id)
  const unavailable = (id: string) => <option value={id} disabled>Unavailable — choose again</option>
  const showProjects = activeTab === 'technical' || activeTab === 'sbom' || (activeTab === 'license' && auth.canDecideLicenses)
  const showGroups = activeTab === 'executive' || (activeTab === 'technical' && auth.isAnyAuditor && !techProjectId)
    || (activeTab === 'license' && auth.canDecideLicenses && !licProjectId)

  const TABS: { id: ReportTab; label: string; icon: typeof ShieldCheck }[] = [
    { id: 'executive', label: 'Executive Summary', icon: ShieldCheck },
    { id: 'technical', label: 'Technical & Vulnerabilities', icon: Bug },
    { id: 'license', label: 'License & Compliance', icon: Scale },
    { id: 'sbom', label: 'SBOM & Interop', icon: Archive },
    { id: 'history', label: 'History & Snapshots', icon: History },
  ]

  function buildTechnicalRequest(format: string): GenerateReportRequest {
    return {
      reportType: 'technical',
      format,
      projectId: techProjectId || null,
      groupId: techProjectId ? null : techGroupId || null,
      tier: techProjectId ? null : techTier || null,
      status: techStatus || null,
      severity: techSeverity || null,
      isKev: techKevOnly ? true : null,
      includeDev: techIncludeDev,
      includeTest: techIncludeTest,
      includeExcluded: techIncludeExcluded,
    }
  }

  const selectedDecTypes = (
    ['PackageDecision', 'LicensePolicy', 'IdentificationRule'] as const
  ).filter((t) => decTypes[t])
  const decDateRangeInvalid = Boolean(decFrom && decTo && decFrom > decTo)

  function buildDecisionRegisterQuery(format: 'html' | 'csv' | 'json'): string {
    const qs = new URLSearchParams()
    qs.set('format', format)
    if (selectedDecTypes.length > 0 && selectedDecTypes.length < 3) {
      for (const t of selectedDecTypes) {
        qs.append('type', t)
      }
    }
    if (decState !== 'All') {
      qs.set('state', decState)
    }
    if (decProjectId) {
      qs.set('projectId', decProjectId)
    }
    if (decFrom) {
      qs.set('from', decFrom)
    }
    if (decTo) {
      qs.set('to', decTo)
    }
    return `?${qs.toString()}`
  }

  return (
    <div className="space-y-6">
      {/* Workspace Tabs */}
      <nav data-tour="reports.tabs" aria-label="Reporting workspace tabs" className="flex flex-wrap gap-1.5 border-b pb-3">
        {TABS.map((tab) => {
          const Icon = tab.icon
          const active = activeTab === tab.id
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => {
                setActiveTab(tab.id)
                setErrorMsg(null)
                setNotice(null)
              }}
              className={cn(
                'inline-flex items-center gap-2 rounded-md px-3 py-2 text-xs font-medium transition-colors',
                active
                  ? 'bg-primary text-primary-foreground shadow-xs'
                  : 'bg-card text-muted-foreground hover:bg-accent hover:text-accent-foreground',
              )}
            >
              <Icon className="h-3.5 w-3.5" />
              <span>{tab.label}</span>
            </button>
          )
        })}
      </nav>

      {showProjects && <ProjectLookupError query={projectsQuery} />}
      {showGroups && groupsQuery.isError && (
        <div role="alert" className="flex items-center gap-2 text-sm text-destructive">
          Could not load groups. {groupsQuery.error.message}
          <Button size="sm" variant="outline" onClick={() => void groupsQuery.refetch()}>Retry groups</Button>
        </div>
      )}

      {notice && (
        <div role="status" className="rounded-md border border-emerald-200 bg-emerald-50 px-4 py-2.5 text-xs text-emerald-800">
          {notice}
        </div>
      )}
      {errorMsg && (
        <div role="alert" className="rounded-md border border-destructive/30 bg-destructive/5 px-4 py-2.5 text-xs text-destructive">
          {errorMsg}
        </div>
      )}

      {/* 1. Executive Summary Tab */}
      {activeTab === 'executive' && (
        <div className="space-y-6">
          <Card data-tour="reports.executive">
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                <ShieldCheck className="h-4 w-4 text-primary" />
                Executive Security &amp; Compliance Summary
              </CardTitle>
              <CardDescription>
                Posture by organization or product group, burn-down trend, SLA/MTTR, blast-radius hotspots,
                and quick-win upgrades generated from the normalized <code className="font-mono">ReportModel</code>.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              {!auth.isAnyAuditor && (
                <div className="flex items-center gap-2 rounded-md border bg-muted/40 px-3 py-2 text-xs text-muted-foreground">
                  <Lock className="h-3.5 w-3.5 shrink-0" />
                  <span>
                    Saved Executive snapshots (PDF/HTML/JSON/CSV) require an <strong>auditor</strong> or the{' '}
                    <strong>Admin</strong> role.
                  </span>
                </div>
              )}

              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <div className="space-y-1">
                  <label className="text-xs font-medium text-muted-foreground">Analysis Window</label>
                  <Select
                    value={String(execDays)}
                    onChange={(e) => setExecDays(Number(e.target.value) as 30 | 90 | 180)}
                  >
                    <option value="30">Last 30 days</option>
                    <option value="90">Last 90 days</option>
                    <option value="180">Last 180 days</option>
                  </Select>
                </div>

                <div className="space-y-1">
                  <label className="text-xs font-medium text-muted-foreground">Product Group</label>
                  <Select value={execGroupId} onChange={(e) => setExecGroupId(e.target.value)}>
                    <option value="">Entire Organization</option>
                    {missingGroup(execGroupId) && unavailable(execGroupId)}
                    {(groupsQuery.data ?? []).map((g) => (
                      <option key={g.id} value={g.id}>
                        {g.name}
                      </option>
                    ))}
                  </Select>
                </div>

                <div className="space-y-1">
                  <label className="text-xs font-medium text-muted-foreground">Criticality Tier</label>
                  <Select
                    value={execTier}
                    onChange={(e) => setExecTier(e.target.value as '' | ProjectCriticalityTier)}
                  >
                    <option value="">All tiers</option>
                    <option value="Tier1">Tier 1 · Critical</option>
                    <option value="Tier2">Tier 2 · Prod</option>
                    <option value="Tier3">Tier 3 · Internal</option>
                    <option value="Experimental">Experimental</option>
                  </Select>
                </div>

                <div className="space-y-1">
                  <label className="text-xs font-medium text-muted-foreground">Owner Team</label>
                  <Input
                    value={execTeam}
                    onChange={(e) => setExecTeam(e.target.value)}
                    placeholder="Optional team filter…"
                  />
                </div>
              </div>

              {auth.isAnyAuditor && (
                <div className="space-y-2">
                  <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                    Generate Saved Snapshot (Async via ReportGenerator)
                  </p>
                  <div className="flex flex-wrap gap-2">
                    <Button
                      type="button"
                      size="sm"
                      variant="default"
                      disabled={missingGroup(execGroupId) || queueArtifactMutation.isPending}
                      onClick={() =>
                        queueArtifactMutation.mutate({
                          reportType: 'executive',
                          format: 'interactive-html',
                          days: execDays,
                          groupId: execGroupId || null,
                          tier: execTier || null,
                          team: execTeam.trim() || null,
                          includeDev: true,
                          includeTest: true,
                          includeExcluded: true,
                        })
                      }
                    >
                      <Sparkles className="mr-1.5 h-3.5 w-3.5" />
                      Generate Interactive Report
                    </Button>
                    {(['pdf', 'html', 'json', 'csv'] as const).map((fmt) => (
                      <Button
                        key={fmt}
                        type="button"
                        size="sm"
                        variant="outline"
                        disabled={missingGroup(execGroupId) || queueArtifactMutation.isPending}
                        onClick={() =>
                          queueArtifactMutation.mutate({
                            reportType: 'executive',
                            format: fmt,
                            days: execDays,
                            groupId: execGroupId || null,
                            tier: execTier || null,
                            team: execTeam.trim() || null,
                            includeDev: true,
                            includeTest: true,
                            includeExcluded: true,
                          })
                        }
                      >
                        <FileText className="mr-1.5 h-3.5 w-3.5" />
                        Generate {fmt.toUpperCase()} Snapshot
                      </Button>
                    ))}
                  </div>
                </div>
              )}

              <div className="space-y-2 border-t pt-3">
                <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                  Quick Direct Preview &amp; Export
                </p>
                <div className="flex flex-wrap gap-2">
                  <Button
                    type="button"
                    size="sm"
                    variant="secondary"
                    disabled={missingGroup(execGroupId) || busyAction !== null}
                    onClick={() => {
                      const qs = buildQuery({
                        days: execDays,
                        groupId: execGroupId,
                        tier: execTier,
                        team: execTeam.trim(),
                        format: 'html',
                      })
                      void runExport(
                        'exec-html',
                        () => openAuthenticatedHtmlReport(`/api/v1/reports/executive${qs}`),
                        'Opened printable Executive Report in a new tab.',
                      )
                    }}
                  >
                    <Printer className="mr-1.5 h-3.5 w-3.5" />
                    Preview Printable HTML
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={missingGroup(execGroupId) || busyAction !== null}
                    onClick={() => {
                      const qs = buildQuery({
                        days: execDays,
                        groupId: execGroupId,
                        tier: execTier,
                        team: execTeam.trim(),
                        format: 'markdown',
                      })
                      void runExport(
                        'exec-md',
                        () =>
                          downloadAuthenticatedReport(
                            `/api/v1/reports/executive${qs}`,
                            `tromba-executive-report-${dateStamp}.md`,
                          ),
                        'Downloaded Executive Report (Markdown).',
                      )
                    }}
                  >
                    <FileText className="mr-1.5 h-3.5 w-3.5" />
                    Markdown
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={missingGroup(execGroupId) || busyAction !== null}
                    onClick={() => {
                      const qs = buildQuery({
                        days: execDays,
                        groupId: execGroupId,
                        tier: execTier,
                        team: execTeam.trim(),
                        format: 'json',
                      })
                      void runExport(
                        'exec-json',
                        () =>
                          downloadAuthenticatedReport(
                            `/api/v1/reports/executive${qs}`,
                            `tromba-executive-report-${dateStamp}.json`,
                          ),
                        'Downloaded Executive Report (JSON).',
                      )
                    }}
                  >
                    <FileCode2 className="mr-1.5 h-3.5 w-3.5" />
                    JSON
                  </Button>
                </div>
              </div>
            </CardContent>
          </Card>

          <ExecutiveDigestCard />
        </div>
      )}

      {/* 2. Technical & Vulnerabilities Tab (CLI Parity) */}
      {activeTab === 'technical' && (
        <Card data-tour="reports.technical">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <Bug className="h-4 w-4 text-primary" />
              Technical &amp; Vulnerabilities Report (CLI Parity)
            </CardTitle>
            <CardDescription>
              Includes severity, reachability verdicts, EPSS/KEV, <code className="font-mono">fixedVersion</code>,
              dependency scope (<code className="font-mono">isDev</code> / <code className="font-mono">isTestProject</code> /{' '}
              <code className="font-mono">isExcluded</code>), and VEX status. Single-project JSON/CSV/SARIF exports
              stream immediately; PDF and multi-project reports execute asynchronously via{' '}
              <code className="font-mono">ReportGenerator</code>.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
              <div className="space-y-1">
                <label className="text-xs font-medium text-muted-foreground">Project</label>
                <Select value={techProjectId} onChange={(e) => setTechProjectId(e.target.value)}>
                  {auth.isAnyAuditor && <option value="">All Projects (Multi-Project)</option>}
                  {missingTechProject && unavailable(techProjectId)}
                  {!auth.isAnyAuditor && !techProjectId && !projects.length && (
                    <option value="">{projectPlaceholder}</option>
                  )}
                  {projects.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name} ({p.slug})
                    </option>
                  ))}
                </Select>
              </div>

              {auth.isAnyAuditor && !techProjectId && (
                <>
                  <div className="space-y-1">
                    <label className="text-xs font-medium text-muted-foreground">Product Group</label>
                    <Select value={techGroupId} onChange={(e) => setTechGroupId(e.target.value)}>
                      <option value="">All groups</option>
                      {missingGroup(techGroupId) && unavailable(techGroupId)}
                      {(groupsQuery.data ?? []).map((g) => (
                        <option key={g.id} value={g.id}>
                          {g.name}
                        </option>
                      ))}
                    </Select>
                  </div>

                  <div className="space-y-1">
                    <label className="text-xs font-medium text-muted-foreground">Criticality Tier</label>
                    <Select
                      value={techTier}
                      onChange={(e) => setTechTier(e.target.value as '' | ProjectCriticalityTier)}
                    >
                      <option value="">All tiers</option>
                      <option value="Tier1">Tier 1 · Critical</option>
                      <option value="Tier2">Tier 2 · Prod</option>
                      <option value="Tier3">Tier 3 · Internal</option>
                      <option value="Experimental">Experimental</option>
                    </Select>
                  </div>
                </>
              )}

              <div className="space-y-1">
                <label className="text-xs font-medium text-muted-foreground">Status</label>
                <Select
                  value={techStatus}
                  onChange={(e) => setTechStatus(e.target.value as '' | FindingStatus)}
                >
                  <option value="">All statuses</option>
                  <option value="Open">Open</option>
                  <option value="Suppressed">Suppressed</option>
                  <option value="Resolved">Resolved</option>
                </Select>
              </div>

              <div className="space-y-1">
                <label className="text-xs font-medium text-muted-foreground">Severity</label>
                <Select
                  value={techSeverity}
                  onChange={(e) => setTechSeverity(e.target.value as '' | FindingSeverity)}
                >
                  <option value="">All severities</option>
                  <option value="Critical">Critical</option>
                  <option value="High">High</option>
                  <option value="Medium">Medium</option>
                  <option value="Low">Low</option>
                  <option value="Unknown">Unknown</option>
                </Select>
              </div>
            </div>

            <div className="flex flex-wrap gap-3 rounded-md border bg-muted/20 p-3 text-xs">
              <label className="inline-flex cursor-pointer items-center gap-2">
                <input type="checkbox" checked={techKevOnly} onChange={(e) => setTechKevOnly(e.target.checked)} className="h-3.5 w-3.5 accent-primary" />
                <span>CISA KEV only</span>
              </label>
              <label className="inline-flex cursor-pointer items-center gap-2">
                <input type="checkbox" checked={techIncludeDev} onChange={(e) => setTechIncludeDev(e.target.checked)} className="h-3.5 w-3.5 accent-primary" />
                <span>Include dev dependencies</span>
              </label>
              <label className="inline-flex cursor-pointer items-center gap-2">
                <input type="checkbox" checked={techIncludeTest} onChange={(e) => setTechIncludeTest(e.target.checked)} className="h-3.5 w-3.5 accent-primary" />
                <span>Include test projects</span>
              </label>
              <label className="inline-flex cursor-pointer items-center gap-2">
                <input type="checkbox" checked={techIncludeExcluded} onChange={(e) => setTechIncludeExcluded(e.target.checked)} className="h-3.5 w-3.5 accent-primary" />
                <span>Include excluded packages</span>
              </label>
            </div>

            {selectedTechProject && (
              <div className="space-y-2">
                <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                  Instant Single-Project Export (Synchronous)
                </p>
                <div className="flex flex-wrap gap-2">
                  <Button
                    type="button"
                    size="sm"
                    variant="default"
                    disabled={busyAction !== null}
                    onClick={() =>
                      void runExport(
                        'tech-sync-interactive-preview',
                        () =>
                          openAuthenticatedPostHtmlReport(
                            '/api/v1/reports/export',
                            buildTechnicalRequest('interactive-html'),
                          ),
                        'Opened Interactive Technical Report in a new tab.',
                      )
                    }
                  >
                    <ExternalLink className="mr-1.5 h-3.5 w-3.5" />
                    Preview Interactive Report
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant="secondary"
                    disabled={busyAction !== null}
                    onClick={() =>
                      void runExport(
                        'tech-sync-interactive-dl',
                        () =>
                          downloadAuthenticatedPostReport(
                            '/api/v1/reports/export',
                            buildTechnicalRequest('interactive-html'),
                            `${selectedTechProject?.slug ?? 'project'}-technical-${dateStamp}.interactive.html`,
                          ),
                        'Downloaded Interactive Technical Report.',
                      )
                    }
                  >
                    <Sparkles className="mr-1.5 h-3.5 w-3.5" />
                    Download Interactive Report
                  </Button>
                  {(['csv', 'json', 'sarif', 'html'] as const).map((fmt) => (
                    <Button
                      key={fmt}
                      type="button"
                      size="sm"
                      variant="outline"
                      disabled={busyAction !== null}
                      onClick={() =>
                        void runExport(
                          `tech-sync-${fmt}`,
                          () =>
                            downloadAuthenticatedPostReport(
                              '/api/v1/reports/export',
                              buildTechnicalRequest(fmt),
                              `${selectedTechProject?.slug ?? 'project'}-technical-${dateStamp}.${fmt}`,
                            ),
                          `Downloaded Technical Report (${fmt.toUpperCase()}).`,
                        )
                      }
                    >
                      <Download className="mr-1.5 h-3.5 w-3.5" />
                      Download {fmt.toUpperCase()}
                    </Button>
                  ))}
                </div>
              </div>
            )}

            <div className="space-y-2 border-t pt-3">
              <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                Saved Snapshots &amp; PDF (Async via ReportGenerator)
              </p>
              <div className="flex flex-wrap gap-2">
                <Button
                  type="button"
                  size="sm"
                  variant="default"
                  disabled={queueArtifactMutation.isPending || missingTechProject || (!techProjectId && (!auth.isAnyAuditor || missingGroup(techGroupId)))}
                  onClick={() => queueArtifactMutation.mutate(buildTechnicalRequest('interactive-html'))}
                >
                  <Sparkles className="mr-1.5 h-3.5 w-3.5" />
                  Generate Interactive Report
                </Button>
                {(['pdf', 'html', 'json', 'csv', 'sarif'] as const).map((fmt) => (
                  <Button
                    key={fmt}
                    type="button"
                    size="sm"
                    variant="secondary"
                    disabled={queueArtifactMutation.isPending || missingTechProject || (!techProjectId && (!auth.isAnyAuditor || missingGroup(techGroupId)))}
                    onClick={() => queueArtifactMutation.mutate(buildTechnicalRequest(fmt))}
                  >
                    <FileText className="mr-1.5 h-3.5 w-3.5" />
                    Generate {fmt.toUpperCase()} Snapshot
                  </Button>
                ))}
              </div>
            </div>
          </CardContent>
        </Card>
      )}

      {/* 3. License & Compliance Tab */}
      {activeTab === 'license' && (
        <div className="space-y-6">
          <Card data-tour="reports.license">
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                <Scale className="h-4 w-4 text-primary" />
                License Inventory, Policy Compliance &amp; NOTICE Generation
              </CardTitle>
              <CardDescription>
                Exports license inventory with <code className="font-mono">licenseSource</code>,{' '}
                <code className="font-mono">obligations</code>, curation status, policy violations,
                VEX register, and <code className="font-mono">NOTICE.txt</code> attribution files.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              {!auth.canDecideLicenses ? (
                <div className="flex items-center gap-2 rounded-md border bg-muted/40 px-3 py-2 text-xs text-muted-foreground">
                  <Lock className="h-3.5 w-3.5 shrink-0" />
                  <span>
                    License &amp; Compliance artifacts require the <strong>License Auditor</strong>, <strong>Auditor</strong> or{' '}
                    <strong>Admin</strong> role.
                  </span>
                </div>
              ) : (
                <>
                  <div className="grid gap-3 sm:grid-cols-2">
                    <div className="space-y-1">
                      <label className="text-xs font-medium text-muted-foreground">Project Scope</label>
                      <Select value={licProjectId} onChange={(e) => setLicProjectId(e.target.value)}>
                        <option value="">All Projects</option>
                        {missingLicProject && unavailable(licProjectId)}
                        {projects.map((p) => (
                          <option key={p.id} value={p.id}>
                            {p.name} ({p.slug})
                          </option>
                        ))}
                      </Select>
                    </div>
                    {!licProjectId && (
                      <div className="space-y-1">
                        <label className="text-xs font-medium text-muted-foreground">Product Group</label>
                        <Select value={licGroupId} onChange={(e) => setLicGroupId(e.target.value)}>
                          <option value="">All groups</option>
                          {missingGroup(licGroupId) && unavailable(licGroupId)}
                          {(groupsQuery.data ?? []).map((g) => (
                            <option key={g.id} value={g.id}>
                              {g.name}
                            </option>
                          ))}
                        </Select>
                      </div>
                    )}
                  </div>

                  {selectedLicProject && (
                    <div className="flex flex-wrap gap-2">
                      <Button
                        type="button"
                        size="sm"
                        variant="default"
                        disabled={busyAction !== null}
                        onClick={() =>
                          void runExport(
                            'lic-sync-interactive-preview',
                            () =>
                              openAuthenticatedPostHtmlReport('/api/v1/reports/export', {
                                reportType: 'license-compliance',
                                format: 'interactive-html',
                                projectId: licProjectId,
                                includeDev: true,
                                includeTest: true,
                                includeExcluded: true,
                              }),
                            'Opened Interactive License Report in a new tab.',
                          )
                        }
                      >
                        <ExternalLink className="mr-1.5 h-3.5 w-3.5" />
                        Preview Interactive Report
                      </Button>
                      <Button
                        type="button"
                        size="sm"
                        variant="secondary"
                        disabled={busyAction !== null}
                        onClick={() =>
                          void runExport(
                            'lic-sync-interactive-dl',
                            () =>
                              downloadAuthenticatedPostReport(
                                '/api/v1/reports/export',
                                {
                                  reportType: 'license-compliance',
                                  format: 'interactive-html',
                                  projectId: licProjectId,
                                  includeDev: true,
                                  includeTest: true,
                                  includeExcluded: true,
                                },
                                `${selectedLicProject.slug}-license-compliance-${dateStamp}.interactive.html`,
                              ),
                            'Downloaded Interactive License Report.',
                          )
                        }
                      >
                        <Sparkles className="mr-1.5 h-3.5 w-3.5" />
                        Download Interactive Report
                      </Button>
                    </div>
                  )}

                  <div className="flex flex-wrap gap-2">
                    <Button
                      type="button"
                      size="sm"
                      variant={selectedLicProject ? 'outline' : 'default'}
                      disabled={queueArtifactMutation.isPending || missingLicProject || (!licProjectId && missingGroup(licGroupId))}
                      onClick={() =>
                        queueArtifactMutation.mutate({
                          reportType: 'license-compliance',
                          format: 'interactive-html',
                          projectId: licProjectId || null,
                          groupId: licProjectId ? null : licGroupId || null,
                          includeDev: true,
                          includeTest: true,
                          includeExcluded: true,
                        })
                      }
                    >
                      <Sparkles className="mr-1.5 h-3.5 w-3.5" />
                      Generate Interactive Report
                    </Button>
                    {(['pdf', 'html', 'notice', 'csv', 'json'] as const).map((fmt) => (
                      <Button
                        key={fmt}
                        type="button"
                        size="sm"
                        variant="outline"
                        disabled={queueArtifactMutation.isPending || missingLicProject || (!licProjectId && missingGroup(licGroupId))}
                        onClick={() =>
                          queueArtifactMutation.mutate({
                            reportType: 'license-compliance',
                            format: fmt,
                            projectId: licProjectId || null,
                            groupId: licProjectId ? null : licGroupId || null,
                            includeDev: true,
                            includeTest: true,
                            includeExcluded: true,
                          })
                        }
                      >
                        <FileText className="mr-1.5 h-3.5 w-3.5" />
                        Generate {fmt === 'notice' ? 'NOTICE.txt' : fmt.toUpperCase()} Snapshot
                      </Button>
                    ))}
                  </div>
                </>
              )}

              <div className="space-y-3 border-t pt-4">
                <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                  Quick Direct Risk-Acceptance Register &amp; Notices
                </p>
                <div className="grid gap-3 sm:grid-cols-2">
                  <Select
                    aria-label="Risk-acceptance register status"
                    value={regStatus}
                    onChange={(e) => setRegStatus(e.target.value as '' | SuppressionStatus)}
                  >
                    <option value="">All suppression statuses</option>
                    <option value="Approved">Approved</option>
                    <option value="Pending">Pending</option>
                    <option value="Rejected">Rejected</option>
                    <option value="Expired">Expired</option>
                  </Select>
                  <div className="flex flex-wrap gap-2">
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      disabled={missingLicProject || busyAction !== null}
                      onClick={() => {
                        const qs = buildQuery({ projectId: licProjectId, status: regStatus, format: 'html' })
                        void runExport(
                          'reg-html',
                          () => openAuthenticatedHtmlReport(`/api/v1/reports/suppressions/register${qs}`),
                          'Opened Risk-Acceptance Register in a new tab.',
                        )
                      }}
                    >
                      <Printer className="mr-1.5 h-3.5 w-3.5" />
                      Register HTML
                    </Button>
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      disabled={missingLicProject || busyAction !== null}
                      onClick={() => {
                        const qs = buildQuery({ projectId: licProjectId, status: regStatus, format: 'csv' })
                        void runExport(
                          'reg-csv',
                          () =>
                            downloadAuthenticatedReport(
                              `/api/v1/reports/suppressions/register${qs}`,
                              `tromba-risk-acceptance-register-${dateStamp}.csv`,
                            ),
                          'Downloaded Risk-Acceptance Register CSV.',
                        )
                      }}
                    >
                      <FileSpreadsheet className="mr-1.5 h-3.5 w-3.5" />
                      Register CSV
                    </Button>
                    {selectedLicProject && (
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        disabled={busyAction !== null}
                        onClick={() =>
                          void runExport(
                            'notices-md',
                            () =>
                              downloadAuthenticatedReport(
                                `/api/v1/reports/third-party-notices/${licProjectId}?format=markdown`,
                                `${selectedLicProject?.slug ?? 'project'}-THIRD-PARTY-NOTICES-${dateStamp}.md`,
                              ),
                            'Downloaded THIRD-PARTY-NOTICES.md.',
                          )
                        }
                      >
                        <Download className="mr-1.5 h-3.5 w-3.5" />
                        Project Notices MD
                      </Button>
                    )}
                  </div>
                </div>
              </div>
            </CardContent>
          </Card>

          {auth.canDecideLicenses && (
            <Card data-tour="reports.decision-register">
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-base">
                  <FileText className="h-4 w-4 text-primary" />
                  Decision register
                </CardTitle>
                <CardDescription>
                  Complete audit register of package decisions, license policies, and license identification
                  rules (in force and ended), showing who decided, when, why, and until when each applied.
                  Suppressions are exported in the separate Risk-Acceptance Register above.
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-2">
                  <p className="text-xs font-medium text-muted-foreground">Decision types</p>
                  <div className="flex flex-wrap gap-4 rounded-md border bg-muted/20 p-3 text-xs">
                    {(
                      [
                        ['PackageDecision', 'Package decisions'],
                        ['LicensePolicy', 'License policies'],
                        ['IdentificationRule', 'Identification rules'],
                      ] as const
                    ).map(([key, label]) => (
                      <label key={key} className="inline-flex cursor-pointer items-center gap-2">
                        <input
                          type="checkbox"
                          checked={decTypes[key]}
                          onChange={(e) =>
                            setDecTypes((prev) => ({ ...prev, [key]: e.target.checked }))
                          }
                          className="h-3.5 w-3.5 accent-primary"
                        />
                        <span>{label}</span>
                      </label>
                    ))}
                  </div>
                </div>

                <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                  <div className="space-y-1">
                    <label htmlFor="dec-reg-state" className="text-xs font-medium text-muted-foreground">
                      State
                    </label>
                    <Select
                      id="dec-reg-state"
                      value={decState}
                      onChange={(e) => setDecState(e.target.value as 'All' | 'InForce' | 'Ended')}
                    >
                      <option value="All">All (in force &amp; ended)</option>
                      <option value="InForce">In force</option>
                      <option value="Ended">Ended</option>
                    </Select>
                  </div>

                  <div className="space-y-1">
                    <label htmlFor="dec-reg-project" className="text-xs font-medium text-muted-foreground">
                      Project (includes Global)
                    </label>
                    <Select
                      id="dec-reg-project"
                      value={decProjectId}
                      onChange={(e) => setDecProjectId(e.target.value)}
                    >
                      <option value="">All projects</option>
                      {missingDecProject && unavailable(decProjectId)}
                      {projects.map((p) => (
                        <option key={p.id} value={p.id}>
                          {p.name} ({p.slug})
                        </option>
                      ))}
                    </Select>
                  </div>

                  <div className="space-y-1">
                    <label htmlFor="dec-reg-from" className="text-xs font-medium text-muted-foreground">
                      From (UTC date)
                    </label>
                    <Input
                      id="dec-reg-from"
                      type="date"
                      value={decFrom}
                      onChange={(e) => setDecFrom(e.target.value)}
                    />
                  </div>

                  <div className="space-y-1">
                    <label htmlFor="dec-reg-to" className="text-xs font-medium text-muted-foreground">
                      To (UTC date)
                    </label>
                    <Input
                      id="dec-reg-to"
                      type="date"
                      value={decTo}
                      onChange={(e) => setDecTo(e.target.value)}
                    />
                  </div>
                </div>

                {selectedDecTypes.length === 0 && (
                  <p role="alert" className="text-xs text-destructive">
                    Select at least one decision type to export.
                  </p>
                )}
                {decDateRangeInvalid && (
                  <p role="alert" className="text-xs text-destructive">
                    The From date must be on or before the To date.
                  </p>
                )}

                <div className="flex flex-wrap gap-2">
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={missingDecProject || busyAction !== null || selectedDecTypes.length === 0 || decDateRangeInvalid}
                    onClick={() => {
                      const qs = buildDecisionRegisterQuery('html')
                      void runExport(
                        'dec-reg-html',
                        () => openAuthenticatedHtmlReport(`/api/v1/reports/decisions/register${qs}`),
                        'Opened Decision register (HTML) in a new tab.',
                      )
                    }}
                  >
                    <Printer className="mr-1.5 h-3.5 w-3.5" />
                    Export HTML
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={missingDecProject || busyAction !== null || selectedDecTypes.length === 0 || decDateRangeInvalid}
                    onClick={() => {
                      const qs = buildDecisionRegisterQuery('csv')
                      void runExport(
                        'dec-reg-csv',
                        () =>
                          downloadAuthenticatedReport(
                            `/api/v1/reports/decisions/register${qs}`,
                            `tromba-decision-register-${dateStamp}.csv`,
                          ),
                        'Downloaded Decision register (CSV).',
                      )
                    }}
                  >
                    <FileSpreadsheet className="mr-1.5 h-3.5 w-3.5" />
                    Export CSV
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={missingDecProject || busyAction !== null || selectedDecTypes.length === 0 || decDateRangeInvalid}
                    onClick={() => {
                      const qs = buildDecisionRegisterQuery('json')
                      void runExport(
                        'dec-reg-json',
                        () =>
                          downloadAuthenticatedReport(
                            `/api/v1/reports/decisions/register${qs}`,
                            `tromba-decision-register-${dateStamp}.json`,
                          ),
                        'Downloaded Decision register (JSON).',
                      )
                    }}
                  >
                    <FileCode2 className="mr-1.5 h-3.5 w-3.5" />
                    Export JSON
                  </Button>
                </div>
              </CardContent>
            </Card>
          )}
        </div>
      )}

      {/* 4. SBOM & Interop Tab */}
      {activeTab === 'sbom' && (
        <Card data-tour="reports.sbom">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <Archive className="h-4 w-4 text-primary" />
              SBOM &amp; Interoperability Exports
            </CardTitle>
            <CardDescription>
              Export CycloneDX 1.6 JSON, SPDX 2.3 or 3.0.1 JSON, CSV, or saved PDF/HTML SBOM snapshots directly
              from stored project inventories. Most tools read SPDX 2.3. Choose 3.0.1 when someone asks for it.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-1">
              <label className="text-xs font-medium text-muted-foreground">Project</label>
              <Select
                value={sbomProjectId}
                onChange={(e) => setSbomProjectId(e.target.value)}
                disabled={projects.length === 0}
              >
                {sbomProjectId && !selectedSbomProject && unavailable(sbomProjectId)}
                {projects.length === 0 ? (
                  <option value="">{projectPlaceholder}</option>
                ) : (
                  projects.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name} ({p.slug} — {toNumber(p.dependencyCount)} deps)
                    </option>
                  ))
                )}
              </Select>
            </div>

            <div className="space-y-2">
              <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                Instant Download (Synchronous)
              </p>
              <div className="flex flex-wrap gap-2">
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={!selectedSbomProject || busyAction !== null}
                  onClick={() =>
                    void runExport(
                      'sbom-cdx',
                      () =>
                        downloadAuthenticatedReport(
                          `/api/v1/reports/sbom/${sbomProjectId}?format=cyclonedx-json`,
                          `${selectedSbomProject?.slug ?? 'project'}-cyclonedx-${dateStamp}.json`,
                        ),
                      'Downloaded CycloneDX 1.6 SBOM.',
                    )
                  }
                >
                  <Download className="mr-1.5 h-3.5 w-3.5" />
                  CycloneDX 1.6 JSON
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={!selectedSbomProject || busyAction !== null}
                  onClick={() =>
                    void runExport(
                      'sbom-spdx',
                      () =>
                        downloadAuthenticatedReport(
                          `/api/v1/reports/sbom/${sbomProjectId}?format=spdx-json`,
                          `${selectedSbomProject?.slug ?? 'project'}-spdx-${dateStamp}.json`,
                        ),
                      'Downloaded SPDX 2.3 SBOM.',
                    )
                  }
                >
                  <Download className="mr-1.5 h-3.5 w-3.5" />
                  SPDX 2.3 JSON
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={!selectedSbomProject || busyAction !== null}
                  onClick={() =>
                    void runExport(
                      'sbom-spdx3',
                      () =>
                        downloadAuthenticatedReport(
                          `/api/v1/reports/sbom/${sbomProjectId}?format=spdx3-json`,
                          `${selectedSbomProject?.slug ?? 'project'}-spdx3-${dateStamp}.json`,
                        ),
                      'Downloaded SPDX 3.0.1 SBOM.',
                    )
                  }
                >
                  <Download className="mr-1.5 h-3.5 w-3.5" />
                  SPDX 3.0.1 JSON
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={!selectedSbomProject || busyAction !== null}
                  onClick={() =>
                    void runExport(
                      'sbom-csv',
                      () =>
                        downloadAuthenticatedReport(
                          `/api/v1/reports/sbom/${sbomProjectId}?format=csv`,
                          `${selectedSbomProject?.slug ?? 'project'}-sbom-${dateStamp}.csv`,
                        ),
                      'Downloaded SBOM CSV.',
                    )
                  }
                >
                  <FileSpreadsheet className="mr-1.5 h-3.5 w-3.5" />
                  SBOM CSV
                </Button>
              </div>
            </div>

            <div className="space-y-2 border-t pt-3">
              <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">Vulnerability Status (VEX)</p>
              <div className="flex flex-wrap gap-2">
                {([['cdx-vex', 'CycloneDX 1.6 VEX JSON', 'vex.cdx'], ['openvex', 'OpenVEX 0.2.0 JSON', 'openvex']] as const).map(([format, label, part]) => (
                  <Button
                    key={format}
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={!selectedSbomProject || busyAction !== null}
                    onClick={() =>
                      void runExport(
                        `vex-${format}`,
                        () =>
                          downloadAuthenticatedReport(
                            `/api/v1/reports/vex/${sbomProjectId}?format=${format}`,
                            `${selectedSbomProject?.slug ?? 'project'}-${dateStamp}.${part}.json`,
                          ),
                        `Downloaded ${label}.`,
                      )
                    }
                  >
                    <Download className="mr-1.5 h-3.5 w-3.5" />
                    {label}
                  </Button>
                ))}
              </div>
              <p className="text-xs text-muted-foreground">
                Says for each known vulnerability whether it affects the project. Without an uploaded reachability analysis, a vulnerability that
                nobody has assessed is listed as under investigation. Approved suppression reasons are included, so check them before you send the file to others.
              </p>
            </div>

            {companyMissing && (
              <p className="text-xs text-muted-foreground">
                The CycloneDX and SPDX 3.0.1 files will not name your company, because the company details are missing.{' '}
                {auth.isAdmin ? (
                  <Link to="/admin/company" className="underline">
                    Enter them
                  </Link>
                ) : (
                  'An Admin can enter them.'
                )}
              </p>
            )}

            <div className="space-y-2 border-t pt-3">
              <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                Saved Snapshots (Async via ReportGenerator)
              </p>
              <div className="flex flex-wrap gap-2">
                {(['cyclonedx', 'spdx', 'spdx3', 'cdx-vex', 'openvex', 'pdf', 'html', 'csv'] as const).map((fmt) => (
                  <Button
                    key={fmt}
                    type="button"
                    size="sm"
                    variant={fmt === 'pdf' ? 'default' : 'secondary'}
                    disabled={!selectedSbomProject || queueArtifactMutation.isPending}
                    onClick={() =>
                      queueArtifactMutation.mutate({
                        reportType: 'sbom',
                        format: fmt,
                        projectId: sbomProjectId,
                        includeDev: true,
                        includeTest: true,
                        includeExcluded: true,
                      })
                    }
                  >
                    <Badge variant="outline" className="mr-1.5 border-current/20 px-1 py-0 text-[10px] uppercase">
                      {fmt}
                    </Badge>
                    Save Snapshot
                  </Button>
                ))}
              </div>
            </div>
          </CardContent>
        </Card>
      )}

      {/* 5. History & Snapshots Tab */}
      {activeTab === 'history' && <ReportsHistoryTab />}
    </div>
  )
}
