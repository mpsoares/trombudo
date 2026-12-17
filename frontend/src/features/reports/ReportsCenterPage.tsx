import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  CalendarClock,
  Download,
  FileCode2,
  FileSpreadsheet,
  FileText,
  Printer,
  Scale,
  Send,
  ShieldCheck,
} from 'lucide-react'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import {
  apiClient,
  downloadAuthenticatedReport,
  extractErrorMessage,
  openAuthenticatedHtmlReport,
} from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { formatDateTime, gradeBadgeClass, toNumber } from '@/lib/format'

type DayOfWeek = components['schemas']['DayOfWeek']
type FindingSeverity = components['schemas']['FindingSeverity']
type FindingStatus = components['schemas']['FindingStatus']
type ProjectCriticalityTier = components['schemas']['ProjectCriticalityTier']
type SuppressionStatus = components['schemas']['SuppressionStatus']

const DAYS_OF_WEEK: DayOfWeek[] = [
  'Monday',
  'Tuesday',
  'Wednesday',
  'Thursday',
  'Friday',
  'Saturday',
  'Sunday',
]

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
  const queryClient = useQueryClient()

  // Shared status messages
  const [busyAction, setBusyAction] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  // 1. Executive Pack filters
  const [execDays, setExecDays] = useState<30 | 90 | 180>(30)
  const [execGroupId, setExecGroupId] = useState('')
  const [execTier, setExecTier] = useState<'' | ProjectCriticalityTier>('')
  const [execTeam, setExecTeam] = useState('')

  // 2. Project SBOM & Third-Party Notices selection
  const [selectedProjectId, setSelectedProjectId] = useState('')

  // 3. Risk-Acceptance Register filters
  const [regProjectId, setRegProjectId] = useState('')
  const [regStatus, setRegStatus] = useState<'' | SuppressionStatus>('')

  // 4. Findings Export filters
  const [findStatus, setFindStatus] = useState<'' | FindingStatus>('Open')
  const [findSeverity, setFindSeverity] = useState<'' | FindingSeverity>('')
  const [findGroupId, setFindGroupId] = useState('')
  const [findTier, setFindTier] = useState<'' | ProjectCriticalityTier>('')
  const [findKevOnly, setFindKevOnly] = useState(false)

  // 5. Weekly Executive Digest state (Admin)
  const [digestEnabled, setDigestEnabled] = useState(false)
  const [digestDay, setDigestDay] = useState<DayOfWeek>('Monday')
  const [digestHour, setDigestHour] = useState(8)
  const [digestStaleDays, setDigestStaleDays] = useState(14)

  const groupsQuery = useQuery({
    queryKey: ['project-groups'],
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/project-groups')
      if (error || !data) throw new Error(extractErrorMessage(error, 'Failed to load groups'))
      return data
    },
  })

  const projectsQuery = useQuery({
    queryKey: ['projects', { page: 1, pageSize: 100 }],
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/projects', {
        params: { query: { page: 1, pageSize: 100 } },
      })
      if (error || !data) throw new Error(extractErrorMessage(error, 'Failed to load projects'))
      return data
    },
  })

  const projects = projectsQuery.data?.items ?? []

  useEffect(() => {
    if (!selectedProjectId && projects.length > 0) {
      setSelectedProjectId(projects[0].id)
    }
  }, [projects, selectedProjectId])

  const digestQuery = useQuery({
    queryKey: ['executive-digest-settings'],
    enabled: auth.isAdmin,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/integrations/executive-digest')
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load digest settings'))
      }
      return data
    },
  })

  useEffect(() => {
    if (!digestQuery.data) return
    setDigestEnabled(digestQuery.data.enabled)
    setDigestDay(digestQuery.data.dayOfWeek)
    setDigestHour(toNumber(digestQuery.data.hourUtc))
    setDigestStaleDays(toNumber(digestQuery.data.staleDaysThreshold))
  }, [digestQuery.data])

  const saveDigestMutation = useMutation({
    mutationFn: async () => {
      const { data, error } = await apiClient.PUT('/api/v1/integrations/executive-digest', {
        body: {
          enabled: digestEnabled,
          dayOfWeek: digestDay,
          hourUtc: digestHour,
          staleDaysThreshold: digestStaleDays,
        },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to save digest schedule'))
      }
      return data
    },
    onSuccess: () => {
      setErrorMsg(null)
      setNotice('Weekly Executive Digest schedule saved.')
      void queryClient.invalidateQueries({ queryKey: ['executive-digest-settings'] })
    },
    onError: (err) => {
      setNotice(null)
      setErrorMsg(err instanceof Error ? err.message : 'Failed to save schedule')
    },
  })

  const sendDigestMutation = useMutation({
    mutationFn: async () => {
      const { data, error } = await apiClient.POST('/api/v1/integrations/executive-digest/send-now')
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to send digest'))
      }
      return data
    },
    onSuccess: (res) => {
      setErrorMsg(null)
      setNotice(res.message)
      void queryClient.invalidateQueries({ queryKey: ['executive-digest-settings'] })
    },
    onError: (err) => {
      setNotice(null)
      setErrorMsg(err instanceof Error ? err.message : 'Failed to send digest')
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

  const selectedProject = projects.find((p) => p.id === selectedProjectId)
  const dateStamp = new Date().toISOString().slice(0, 10)

  return (
    <div className="space-y-6">
      {notice && (
        <div className="rounded-md border border-emerald-200 bg-emerald-50 px-4 py-2.5 text-xs text-emerald-800">
          {notice}
        </div>
      )}
      {errorMsg && (
        <div className="rounded-md border border-destructive/30 bg-destructive/5 px-4 py-2.5 text-xs text-destructive">
          {errorMsg}
        </div>
      )}

      {/* 1. Executive Security & Compliance Pack */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ShieldCheck className="h-4 w-4 text-primary" />
            Executive Security &amp; Compliance Pack
          </CardTitle>
          <CardDescription>
            Board-ready summary of Org Health Grade, SLA/MTTR, Quick-Win upgrades, Blast-Radius
            hotspots, and license posture — styled for clean Print / Save as PDF.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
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

          <div className="flex flex-wrap gap-2">
            <Button
              type="button"
              size="sm"
              disabled={busyAction !== null}
              onClick={() => {
                const qs = buildQuery({
                  days: execDays,
                  groupId: execGroupId,
                  tier: execTier,
                  team: execTeam.trim(),
                  format: 'html',
                })
                void runExport(
                  'exec-html-preview',
                  () => openAuthenticatedHtmlReport(`/api/v1/reports/executive${qs}`),
                  'Opened printable Executive Report in a new tab.',
                )
              }}
            >
              <Printer className="mr-1.5 h-4 w-4" />
              Preview &amp; Print / PDF
            </Button>

            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={busyAction !== null}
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
              <FileText className="mr-1.5 h-4 w-4" />
              Download Markdown
            </Button>

            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={busyAction !== null}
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
              <FileCode2 className="mr-1.5 h-4 w-4" />
              Download JSON
            </Button>
          </div>
        </CardContent>
      </Card>

      {/* Row 2: Project SBOM & Notices + Risk-Acceptance Register */}
      <div className="grid gap-4 lg:grid-cols-2">
        {/* 2. Project SBOM & Third-Party License Notices */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <Scale className="h-4 w-4 text-muted-foreground" />
              Project SBOM &amp; Third-Party Notices
            </CardTitle>
            <CardDescription>
              Generate industry-standard CycloneDX 1.5 / SPDX 2.3 SBOMs and legal attribution
              notices directly from stored inventory.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-1">
              <label className="text-xs font-medium text-muted-foreground">Project</label>
              <Select
                value={selectedProjectId}
                onChange={(e) => setSelectedProjectId(e.target.value)}
                disabled={projects.length === 0}
              >
                {projects.length === 0 ? (
                  <option value="">No projects available</option>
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
                SBOM Formats
              </p>
              <div className="flex flex-wrap gap-2">
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={!selectedProjectId || busyAction !== null}
                  onClick={() =>
                    void runExport(
                      'sbom-cdx',
                      () =>
                        downloadAuthenticatedReport(
                          `/api/v1/reports/sbom/${selectedProjectId}?format=cyclonedx-json`,
                          `${selectedProject?.slug ?? 'project'}-cyclonedx-${dateStamp}.json`,
                        ),
                      'Downloaded CycloneDX 1.5 SBOM.',
                    )
                  }
                >
                  <Download className="mr-1.5 h-3.5 w-3.5" />
                  CycloneDX 1.5 JSON
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={!selectedProjectId || busyAction !== null}
                  onClick={() =>
                    void runExport(
                      'sbom-spdx',
                      () =>
                        downloadAuthenticatedReport(
                          `/api/v1/reports/sbom/${selectedProjectId}?format=spdx-json`,
                          `${selectedProject?.slug ?? 'project'}-spdx-${dateStamp}.json`,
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
                  disabled={!selectedProjectId || busyAction !== null}
                  onClick={() =>
                    void runExport(
                      'sbom-csv',
                      () =>
                        downloadAuthenticatedReport(
                          `/api/v1/reports/sbom/${selectedProjectId}?format=csv`,
                          `${selectedProject?.slug ?? 'project'}-sbom-${dateStamp}.csv`,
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
              <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                Third-Party License Notices
              </p>
              <div className="flex flex-wrap gap-2">
                <Button
                  type="button"
                  size="sm"
                  disabled={!selectedProjectId || busyAction !== null}
                  onClick={() =>
                    void runExport(
                      'notices-html',
                      () =>
                        openAuthenticatedHtmlReport(
                          `/api/v1/reports/third-party-notices/${selectedProjectId}?format=html`,
                        ),
                      'Opened Third-Party Notices in a new tab.',
                    )
                  }
                >
                  <Printer className="mr-1.5 h-3.5 w-3.5" />
                  Preview &amp; Print HTML
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={!selectedProjectId || busyAction !== null}
                  onClick={() =>
                    void runExport(
                      'notices-md',
                      () =>
                        downloadAuthenticatedReport(
                          `/api/v1/reports/third-party-notices/${selectedProjectId}?format=markdown`,
                          `${selectedProject?.slug ?? 'project'}-THIRD-PARTY-NOTICES-${dateStamp}.md`,
                        ),
                      'Downloaded THIRD-PARTY-NOTICES.md.',
                    )
                  }
                >
                  <FileText className="mr-1.5 h-3.5 w-3.5" />
                  Download Markdown
                </Button>
              </div>
            </div>
          </CardContent>
        </Card>

        {/* 3. ISO 27001 / SOC 2 Risk-Acceptance Register */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <FileText className="h-4 w-4 text-muted-foreground" />
              Risk-Acceptance Register (ISO 27001 / SOC 2)
            </CardTitle>
            <CardDescription>
              Auditable register of all security &amp; license suppressions with justifications,
              approvers, review timestamps, and expiry dates.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="space-y-1">
                <label className="text-xs font-medium text-muted-foreground">Project Scope</label>
                <Select value={regProjectId} onChange={(e) => setRegProjectId(e.target.value)}>
                  <option value="">All Projects + Global</option>
                  {projects.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name}
                    </option>
                  ))}
                </Select>
              </div>
              <div className="space-y-1">
                <label className="text-xs font-medium text-muted-foreground">Status</label>
                <Select
                  value={regStatus}
                  onChange={(e) => setRegStatus(e.target.value as '' | SuppressionStatus)}
                >
                  <option value="">All statuses</option>
                  <option value="Approved">Approved</option>
                  <option value="Pending">Pending</option>
                  <option value="Rejected">Rejected</option>
                  <option value="Expired">Expired</option>
                </Select>
              </div>
            </div>

            <div className="flex flex-wrap gap-2">
              <Button
                type="button"
                size="sm"
                disabled={busyAction !== null}
                onClick={() => {
                  const qs = buildQuery({
                    projectId: regProjectId,
                    status: regStatus,
                    format: 'html',
                  })
                  void runExport(
                    'reg-html',
                    () => openAuthenticatedHtmlReport(`/api/v1/reports/suppressions/register${qs}`),
                    'Opened Risk-Acceptance Register in a new tab.',
                  )
                }}
              >
                <Printer className="mr-1.5 h-4 w-4" />
                Preview &amp; Print / PDF
              </Button>
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={busyAction !== null}
                onClick={() => {
                  const qs = buildQuery({
                    projectId: regProjectId,
                    status: regStatus,
                    format: 'csv',
                  })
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
                <FileSpreadsheet className="mr-1.5 h-4 w-4" />
                Download CSV
              </Button>
            </div>
          </CardContent>
        </Card>
      </div>

      {/* 4. Cross-Project Findings Export */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <FileSpreadsheet className="h-4 w-4 text-muted-foreground" />
            Findings Export (CSV / SARIF 2.1.0 / JSON)
          </CardTitle>
          <CardDescription>
            Export up to 5,000 filtered cross-project findings for spreadsheets, BI tools, or
            SARIF-compatible code scanning platforms.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
            <Select
              aria-label="Findings export status"
              value={findStatus}
              onChange={(e) => setFindStatus(e.target.value as '' | FindingStatus)}
            >
              <option value="">All statuses</option>
              <option value="Open">Open</option>
              <option value="Suppressed">Suppressed</option>
              <option value="Resolved">Resolved</option>
            </Select>

            <Select
              aria-label="Findings export severity"
              value={findSeverity}
              onChange={(e) => setFindSeverity(e.target.value as '' | FindingSeverity)}
            >
              <option value="">All severities</option>
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
            </Select>

            <Select
              aria-label="Findings export group"
              value={findGroupId}
              onChange={(e) => setFindGroupId(e.target.value)}
            >
              <option value="">All groups</option>
              {(groupsQuery.data ?? []).map((g) => (
                <option key={g.id} value={g.id}>
                  {g.name}
                </option>
              ))}
            </Select>

            <Select
              aria-label="Findings export tier"
              value={findTier}
              onChange={(e) => setFindTier(e.target.value as '' | ProjectCriticalityTier)}
            >
              <option value="">All tiers</option>
              <option value="Tier1">Tier 1 · Critical</option>
              <option value="Tier2">Tier 2 · Prod</option>
              <option value="Tier3">Tier 3 · Internal</option>
              <option value="Experimental">Experimental</option>
            </Select>

            <label className="inline-flex cursor-pointer items-center gap-2 rounded-md border px-3 text-xs">
              <input
                type="checkbox"
                checked={findKevOnly}
                onChange={(e) => setFindKevOnly(e.target.checked)}
                className="h-3.5 w-3.5 accent-primary"
              />
              <span>CISA KEV only</span>
            </label>
          </div>

          <div className="flex flex-wrap gap-2">
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={busyAction !== null}
              onClick={() => {
                const qs = buildQuery({
                  status: findStatus,
                  severity: findSeverity,
                  groupId: findGroupId,
                  tier: findTier,
                  isKev: findKevOnly ? true : undefined,
                  format: 'csv',
                })
                void runExport(
                  'find-csv',
                  () =>
                    downloadAuthenticatedReport(
                      `/api/v1/reports/findings/export${qs}`,
                      `tromba-findings-${dateStamp}.csv`,
                    ),
                  'Downloaded Findings CSV.',
                )
              }}
            >
              <FileSpreadsheet className="mr-1.5 h-4 w-4" />
              Export CSV
            </Button>

            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={busyAction !== null}
              onClick={() => {
                const qs = buildQuery({
                  status: findStatus,
                  severity: findSeverity,
                  groupId: findGroupId,
                  tier: findTier,
                  isKev: findKevOnly ? true : undefined,
                  format: 'sarif',
                })
                void runExport(
                  'find-sarif',
                  () =>
                    downloadAuthenticatedReport(
                      `/api/v1/reports/findings/export${qs}`,
                      `tromba-findings-${dateStamp}.sarif`,
                    ),
                  'Downloaded Findings SARIF 2.1.0.',
                )
              }}
            >
              <FileCode2 className="mr-1.5 h-4 w-4" />
              Export SARIF 2.1.0
            </Button>

            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={busyAction !== null}
              onClick={() => {
                const qs = buildQuery({
                  status: findStatus,
                  severity: findSeverity,
                  groupId: findGroupId,
                  tier: findTier,
                  isKev: findKevOnly ? true : undefined,
                  format: 'json',
                })
                void runExport(
                  'find-json',
                  () =>
                    downloadAuthenticatedReport(
                      `/api/v1/reports/findings/export${qs}`,
                      `tromba-findings-${dateStamp}.json`,
                    ),
                  'Downloaded Findings JSON.',
                )
              }}
            >
              <Download className="mr-1.5 h-4 w-4" />
              Export JSON
            </Button>
          </div>
        </CardContent>
      </Card>

      {/* 5. Weekly Executive Digest Schedule (Admin) */}
      <Card>
        <CardHeader className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <CardTitle className="flex items-center gap-2 text-base">
              <CalendarClock className="h-4 w-4 text-muted-foreground" />
              Weekly Executive Digest (Microsoft Teams)
            </CardTitle>
            <CardDescription>
              Automatically delivers a weekly Adaptive Card summary to your Global Teams webhook
              (Health Grade, Open Critical/High/KEV, Overdue SLAs, Top Quick Win, and Stale Repos).
            </CardDescription>
          </div>
          {digestQuery.data?.lastSentAt && (
            <Badge variant="secondary" className="w-fit text-[11px]">
              Last sent: {formatDateTime(digestQuery.data.lastSentAt)}
            </Badge>
          )}
        </CardHeader>
        <CardContent>
          {!auth.isAdmin ? (
            <p className="text-xs text-muted-foreground">
              Sign in as an <strong>Admin</strong> to configure or trigger the Weekly Executive
              Digest schedule.
            </p>
          ) : digestQuery.isPending ? (
            <p className="text-xs text-muted-foreground">Loading digest schedule…</p>
          ) : (
            <div className="space-y-4">
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <label className="inline-flex cursor-pointer items-center gap-2 rounded-md border px-3 py-2 text-xs font-medium">
                  <input
                    type="checkbox"
                    checked={digestEnabled}
                    onChange={(e) => setDigestEnabled(e.target.checked)}
                    className="h-4 w-4 accent-primary"
                  />
                  <span>Enable weekly digest</span>
                </label>

                <div className="space-y-1">
                  <label className="text-xs font-medium text-muted-foreground">Day of Week</label>
                  <Select
                    value={digestDay}
                    onChange={(e) => setDigestDay(e.target.value as DayOfWeek)}
                  >
                    {DAYS_OF_WEEK.map((d) => (
                      <option key={d} value={d}>
                        {d}
                      </option>
                    ))}
                  </Select>
                </div>

                <div className="space-y-1">
                  <label className="text-xs font-medium text-muted-foreground">Hour (UTC)</label>
                  <Select
                    value={String(digestHour)}
                    onChange={(e) => setDigestHour(Number(e.target.value))}
                  >
                    {Array.from({ length: 24 }, (_, h) => (
                      <option key={h} value={h}>
                        {String(h).padStart(2, '0')}:00 UTC
                      </option>
                    ))}
                  </Select>
                </div>

                <div className="space-y-1">
                  <label className="text-xs font-medium text-muted-foreground">
                    Stale Repo Threshold (days)
                  </label>
                  <Input
                    type="number"
                    min={1}
                    max={365}
                    value={digestStaleDays}
                    onChange={(e) => setDigestStaleDays(Math.max(1, Number(e.target.value) || 14))}
                  />
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <Button
                  type="button"
                  size="sm"
                  disabled={saveDigestMutation.isPending}
                  onClick={() => saveDigestMutation.mutate()}
                >
                  {saveDigestMutation.isPending ? 'Saving…' : 'Save Schedule'}
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={sendDigestMutation.isPending}
                  onClick={() => sendDigestMutation.mutate()}
                >
                  <Send className="mr-1.5 h-3.5 w-3.5" />
                  {sendDigestMutation.isPending ? 'Sending…' : 'Send Digest Now'}
                </Button>
              </div>

              {sendDigestMutation.data && (
                <div className="rounded-md border bg-muted/30 p-3 text-xs">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold">Latest Digest Snapshot:</span>
                    <Badge
                      variant="outline"
                      className={gradeBadgeClass(sendDigestMutation.data.snapshot.healthGrade)}
                    >
                      Grade {sendDigestMutation.data.snapshot.healthGrade} (
                      {toNumber(sendDigestMutation.data.snapshot.healthScore)}/100)
                    </Badge>
                    <span>
                      {toNumber(sendDigestMutation.data.snapshot.activeProjectsCount)} projects ·{' '}
                      {toNumber(sendDigestMutation.data.snapshot.openTotal)} open (
                      {toNumber(sendDigestMutation.data.snapshot.openCritical)}C /{' '}
                      {toNumber(sendDigestMutation.data.snapshot.openHigh)}H /{' '}
                      {toNumber(sendDigestMutation.data.snapshot.kevOpenCount)} KEV) ·{' '}
                      {toNumber(sendDigestMutation.data.snapshot.overdueSlaCount)} overdue SLA
                    </span>
                  </div>
                  {sendDigestMutation.data.snapshot.topQuickWin && (
                    <p className="mt-1 text-muted-foreground">
                      Top Quick Win:{' '}
                      <code className="font-mono text-foreground">
                        {sendDigestMutation.data.snapshot.topQuickWin}
                      </code>
                    </p>
                  )}
                </div>
              )}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
