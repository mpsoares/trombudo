import { ReferenceLinks } from '@/components/ReferenceLinks'
import { useState } from 'react'
import {
  Archive,
  ArrowLeft,
  Boxes,
  ExternalLink,
  FolderKanban,
  FolderTree,
  GitBranch,
  GitCommitHorizontal,
  GitPullRequest,
  History,
  LayoutDashboard,
  Mail,
  Package,
  Pencil,
  Scale,
  Settings,
  ShieldAlert,
  Tag,
  Users,
  Wrench,
} from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ProjectFindingsTable } from '@/features/findings/ProjectFindingsTable'
import { RemediationPlanView } from '@/features/findings/RemediationPlanView'
import { AssessmentBadge, ProjectAssessmentCard } from '@/features/assessment/Assessment'
import { useProjectComponents } from '@/features/projects/ComponentPrimitives'
import { ProjectComponentsSummary, ProjectComponentsTab } from '@/features/projects/ProjectComponentsTab'
import { ProjectDependenciesTab } from '@/features/projects/ProjectDependenciesTab'
import { ProjectFormModal } from '@/features/projects/ProjectFormModal'
import { ProjectScores } from '@/features/packages/PackageScores'
import { useProject } from '@/features/projects/useProject'
import { ProjectScansTab } from '@/features/projects/ProjectScansTab'
import { ProjectAiReviews } from './ProjectAiReviews'
import { ProjectSettingsTab } from '@/features/projects/ProjectSettingsTab'
import { VendorBadge } from '@/features/projects/VendorBadge'
import { useAuth } from '@/lib/auth-context'
import {
  formatDateTime,
  severityBadgeClass,
  tierBadgeClass,
  tierLabel,
  toNumber,
} from '@/lib/format'
import { Link, useRouter } from '@/lib/router'

type WorkspaceTab = 'overview' | 'components' | 'findings' | 'remediation' | 'dependencies' | 'scans' | 'ai-reviews' | 'settings'

function parseTab(search: string): WorkspaceTab {
  const tab = new URLSearchParams(search).get('tab')
  if (
    tab === 'components' ||
    tab === 'findings' ||
    tab === 'remediation' ||
    tab === 'dependencies' ||
    tab === 'scans' ||
    tab === 'ai-reviews' ||
    tab === 'settings'
  ) {
    return tab
  }
  return 'overview'
}

export function ProjectDetailPage({ projectId }: { projectId: string }) {
  const auth = useAuth()
  const { route, search, navigate } = useRouter()
  const reviewId = route.page === 'project-detail' ? route.reviewId : undefined
  const pathname = `/projects/${encodeURIComponent(projectId)}`
  // The URL holds the tab, so tabs and components can be linked and the back button works.
  const activeTab = reviewId ? 'ai-reviews' : parseTab(search)
  const setActiveTab = (tab: WorkspaceTab) =>
    navigate(tab === 'overview' ? pathname : `${pathname}?tab=${tab}`)
  const componentsQuery = useProjectComponents(projectId, 'active')
  const [editModalOpen, setEditModalOpen] = useState(false)

  const detailQuery = useProject(projectId)

  if (detailQuery.isPending) {
    return <p className="py-12 text-center text-sm text-muted-foreground">Loading project…</p>
  }

  if (detailQuery.isError || !detailQuery.data) {
    return (
      <div className="space-y-4">
        <Link
          to="/projects"
          className="inline-flex items-center gap-1.5 text-sm font-medium text-muted-foreground hover:text-foreground"
        >
          <ArrowLeft className="h-4 w-4" />
          Back to Projects
        </Link>
        <div className="rounded-md border border-destructive/30 bg-destructive/5 p-4 text-sm text-destructive">
          {detailQuery.error instanceof Error ? detailQuery.error.message : 'Project not found'}
        </div>
      </div>
    )
  }

  const project = detailQuery.data
  const latestScan = project.latestScan
  const maxLicenseCount = Math.max(1, ...project.licenseBreakdown.map((l) => toNumber(l.totalCount)))
  const totalOpenFindings = toNumber(project.openFindings.total)
  const dependencyCount = toNumber(project.dependencyCount)

  const tabs: Array<{
    id: WorkspaceTab
    label: string
    icon: typeof LayoutDashboard
    count?: number
  }> = [
    { id: 'overview', label: 'Overview', icon: LayoutDashboard },
    {
      id: 'components',
      label: 'Components',
      icon: FolderTree,
      count: componentsQuery.data?.items.filter((c) => c.kind !== 'Unattributed').length,
    },
    { id: 'findings', label: 'Findings', icon: ShieldAlert, count: totalOpenFindings },
    { id: 'remediation', label: 'Remediation Plan', icon: Wrench },
    { id: 'dependencies', label: 'SBOM Dependencies', icon: Boxes, count: dependencyCount },
    { id: 'scans', label: 'Scan History & Diffs', icon: History },
    { id: 'ai-reviews', label: 'AI Reviews', icon: GitPullRequest },
    { id: 'settings', label: 'Settings & Onboarding', icon: Settings },
  ]

  return (
    <div className="space-y-6">
      {/* Header */}
      <div data-tour="project.header" className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
        <div className="space-y-1.5">
          <Link
            to="/projects"
            className="inline-flex items-center gap-1.5 text-xs font-medium text-muted-foreground hover:text-foreground"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            Projects
          </Link>
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-2xl font-bold tracking-tight">{project.name}</h2>
            <Badge variant="outline" className={tierBadgeClass(project.criticalityTier)}>
              {tierLabel(project.criticalityTier)}
            </Badge>
            {project.isArchived && (
              <Badge variant="secondary" className="gap-1">
                <Archive className="h-3 w-3" />
                Archived
              </Badge>
            )}
            <AssessmentBadge
              status={project.assessment?.status}
              reportView={project.assessment?.reportView}
              incomplete={project.assessment?.incomplete ?? false}
            />
          </div>
          <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs text-muted-foreground">
            <span className="font-mono">{project.slug}</span>
            <span>•</span>
            <span className="inline-flex items-center gap-1">
              <GitBranch className="h-3.5 w-3.5" />
              Default: <strong className="font-mono text-foreground">{project.defaultBranch}</strong>
            </span>
            {project.groupName && (
              <>
                <span>•</span>
                <span className="inline-flex items-center gap-1">
                  <FolderKanban className="h-3.5 w-3.5" />
                  <span className="font-medium text-foreground">{project.groupName}</span>
                </span>
              </>
            )}
            {project.origin === 'ThirdParty' && (
              <>
                <span>•</span>
                <VendorBadge project={project} />
              </>
            )}
            {project.ownerTeam && (
              <>
                <span>•</span>
                <span className="inline-flex items-center gap-1">
                  <Users className="h-3.5 w-3.5" />
                  {project.ownerTeam}
                </span>
              </>
            )}
            {project.ownerEmail && (
              <>
                <span>•</span>
                <a
                  href={`mailto:${project.ownerEmail}`}
                  className="inline-flex items-center gap-1 hover:text-foreground hover:underline"
                >
                  <Mail className="h-3 w-3" />
                  {project.ownerEmail}
                </a>
              </>
            )}
            {project.repositoryUrl && (
              <>
                <span>•</span>
                <a
                  href={project.repositoryUrl}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1 text-primary hover:underline"
                >
                  Repository
                  <ExternalLink className="h-3 w-3" />
                </a>
              </>
            )}
          </div>

          {project.tags.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 pt-1">
              {project.tags.map((tag) => (
                <span
                  key={tag}
                  className="inline-flex items-center gap-1 rounded-md border bg-muted/50 px-2 py-0.5 text-[11px] font-medium text-muted-foreground"
                >
                  <Tag className="h-2.5 w-2.5" />
                  {tag}
                </span>
              ))}
            </div>
          )}
          <ProjectScores projectId={projectId} />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="flex flex-wrap items-center gap-1.5">
            <Badge variant="outline" className={severityBadgeClass('Critical')}>
              {toNumber(project.openFindings.critical)} Critical
            </Badge>
            <Badge variant="outline" className={severityBadgeClass('High')}>
              {toNumber(project.openFindings.high)} High
            </Badge>
            <Badge variant="outline" className={severityBadgeClass('Medium')}>
              {toNumber(project.openFindings.medium)} Medium
            </Badge>
            <Badge variant="outline" className={severityBadgeClass('Low')}>
              {toNumber(project.openFindings.low)} Low
            </Badge>
          </div>
          {auth.isAdmin && (
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setEditModalOpen(true)}
            >
              <Pencil className="mr-1.5 h-3.5 w-3.5" />
              Edit
            </Button>
          )}
        </div>
      </div>

      {/* Archived banner */}
      {project.isArchived && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-300 bg-amber-50 px-4 py-2.5 text-xs text-amber-900">
          <div className="flex items-center gap-2">
            <Archive className="h-4 w-4 shrink-0" />
            <span>
              This project was archived
              {project.archivedAt ? ` on ${formatDateTime(project.archivedAt)}` : ''}. It is hidden
              from default project views and ActiveScan background jobs.
            </span>
          </div>
          {auth.isAdmin && (
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setActiveTab('settings')}
            >
              Manage Lifecycle
            </Button>
          )}
        </div>
      )}

      {/* Workspace Tabs */}
      <div data-tour="project.tabs" className="flex flex-wrap gap-1 border-b">
        {tabs.map((tab) => {
          const Icon = tab.icon
          const active = activeTab === tab.id
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveTab(tab.id)}
              className={`-mb-px inline-flex items-center gap-1.5 border-b-2 px-3 py-2 text-sm font-medium transition-colors ${
                active
                  ? 'border-primary text-primary'
                  : 'border-transparent text-muted-foreground hover:border-border hover:text-foreground'
              }`}
            >
              <Icon className="h-4 w-4" />
              <span>{tab.label}</span>
              {tab.count !== undefined && (
                <span
                  className={`rounded-full px-1.5 py-0.5 text-[10px] font-semibold ${
                    active ? 'bg-primary/10 text-primary' : 'bg-muted text-muted-foreground'
                  }`}
                >
                  {tab.count}
                </span>
              )}
            </button>
          )
        })}
      </div>

      {/* Tab Content */}
      {activeTab === 'overview' && (
        <div className="space-y-6">
          <ProjectComponentsSummary projectId={projectId} />
          <ProjectAssessmentCard assessment={project.assessment} />
          <div className="grid gap-4 lg:grid-cols-2">
            <Card data-tour="project.latest-scan">
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-base">
                  <Package className="h-4 w-4 text-muted-foreground" />
                  Latest Scan & SBOM Status
                </CardTitle>
                <CardDescription>
                  {latestScan
                    ? `Scanned ${formatDateTime(latestScan.scannedAt)}`
                    : 'No scans uploaded yet'}
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4 text-sm">
                {latestScan ? (
                  <>
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <Badge variant="secondary">{latestScan.source}</Badge>
                      <span className="inline-flex items-center gap-1 font-mono">
                        <GitBranch className="h-3.5 w-3.5 text-muted-foreground" />
                        {latestScan.branch}
                      </span>
                      <span className="inline-flex items-center gap-1 font-mono text-muted-foreground">
                        <GitCommitHorizontal className="h-3.5 w-3.5" />
                        {latestScan.commitSha.slice(0, 12)}
                      </span>
                    </div>

                    <div className="grid grid-cols-3 gap-3 rounded-md border bg-muted/30 p-3 text-center">
                      <div>
                        <p className="text-lg font-bold">{dependencyCount}</p>
                        <p className="text-xs text-muted-foreground">Active Deps</p>
                      </div>
                      <div>
                        <p className="text-lg font-bold">
                          +{toNumber(latestScan.summary.newFindings)}
                        </p>
                        <p className="text-xs text-muted-foreground">New Findings</p>
                      </div>
                      <div>
                        <p className="text-lg font-bold">
                          {toNumber(latestScan.summary.resolvedFindings)}
                        </p>
                        <p className="text-xs text-muted-foreground">Resolved</p>
                      </div>
                    </div>

                    <div className="flex flex-wrap gap-2">
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        onClick={() => setActiveTab('dependencies')}
                      >
                        Browse SBOM ({dependencyCount})
                      </Button>
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        onClick={() => setActiveTab('scans')}
                      >
                        Compare Scans
                      </Button>
                    </div>
                  </>
                ) : (
                  <div className="space-y-3">
                    <p className="text-xs text-muted-foreground">
                      Waiting for first scan from Tromba CLI. Configure your CI pipeline or run a
                      local scan using the onboarding snippets.
                    </p>
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      onClick={() => setActiveTab('settings')}
                    >
                      Open CI Onboarding Snippets
                    </Button>
                  </div>
                )}
              </CardContent>
            </Card>

            <Card data-tour="project.licenses">
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-base">
                  <Scale className="h-4 w-4 text-muted-foreground" />
                  License Breakdown
                </CardTitle>
                <CardDescription>
                  SPDX licenses across this project&apos;s SBOM and any active license policy
                  findings.
                </CardDescription>
              </CardHeader>
              <CardContent>
                {project.licenseBreakdown.length === 0 ? (
                  <p className="py-6 text-center text-xs text-muted-foreground">
                    No license metadata or policy findings recorded for this project yet.
                  </p>
                ) : (
                  <div className="space-y-3">
                    {project.licenseBreakdown.map((item) => {
                      const total = toNumber(item.totalCount)
                      const pkgCount = toNumber(item.packageCount)
                      const open = toNumber(item.openCount)
                      const suppressed = toNumber(item.suppressedCount)
                      const pct = Math.round((total / maxLicenseCount) * 100)
                      return (
                        <div key={item.spdxId} className="space-y-1">
                          <div className="flex items-center justify-between text-xs">
                            <span className="font-mono font-semibold"><ReferenceLinks id={item.spdxId} license /></span>
                            <span className="text-muted-foreground">
                              {pkgCount > 0 ? `${pkgCount} pkg${pkgCount === 1 ? '' : 's'}` : ''}
                              {pkgCount > 0 && (open > 0 || suppressed > 0) ? ' • ' : ''}
                              {open > 0 ? `${open} open` : ''}
                              {open > 0 && suppressed > 0 ? ' • ' : ''}
                              {suppressed > 0 ? `${suppressed} suppressed` : ''}
                            </span>
                          </div>
                          <div className="h-2 w-full overflow-hidden rounded-full bg-secondary">
                            <div
                              className={
                                open > 0
                                  ? 'h-full rounded-full bg-destructive transition-all'
                                  : 'h-full rounded-full bg-primary transition-all'
                              }
                              style={{ width: `${pct}%` }}
                            />
                          </div>
                        </div>
                      )
                    })}
                  </div>
                )}
              </CardContent>
            </Card>
          </div>

          {/* Open Findings preview right on Overview */}
          <ProjectFindingsTable
            projectId={projectId}
            slaIncludesNonProduction={project.slaIncludesNonProduction}
          />
        </div>
      )}

      {activeTab === 'components' && (
        <ProjectComponentsTab
          project={project}
          componentId={new URLSearchParams(search).get('component')}
        />
      )}

      {activeTab === 'findings' && (
        <ProjectFindingsTable
          projectId={projectId}
          slaIncludesNonProduction={project.slaIncludesNonProduction}
        />
      )}

      {activeTab === 'remediation' && (
        <RemediationPlanView
          mode="project"
          projectId={projectId}
          projectSlug={project.slug}
          slaIncludesNonProduction={project.slaIncludesNonProduction}
        />
      )}

      {activeTab === 'dependencies' && <ProjectDependenciesTab projectId={projectId} />}

      {activeTab === 'scans' && (
        <ProjectScansTab
          project={project}
          onViewDependencies={() => setActiveTab('dependencies')}
        />
      )}

      {activeTab === 'ai-reviews' && <ProjectAiReviews key={projectId} projectId={projectId} reviewId={reviewId} />}
      {activeTab === 'settings' && (
        <ProjectSettingsTab project={project} onEditClick={() => setEditModalOpen(true)} />
      )}

      <ProjectFormModal
        open={editModalOpen}
        editing={project}
        onClose={() => setEditModalOpen(false)}
      />
    </div>
  )
}
