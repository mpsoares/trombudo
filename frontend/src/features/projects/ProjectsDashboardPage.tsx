import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  Archive,
  ArrowRight,
  FolderGit2,
  FolderKanban,
  GitBranch,
  Package,
  Plus,
  Search,
  ShieldAlert,
  Tag,
  Users,
} from 'lucide-react'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { AssessmentBadge } from '@/features/assessment/Assessment'
import { ProjectFormModal } from '@/features/projects/ProjectFormModal'
import { ProjectGroupsModal } from '@/features/projects/ProjectGroupsModal'
import { VendorBadge } from '@/features/projects/VendorBadge'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import {
  formatDateTime,
  NO_DATA_BADGE_CLASS,
  severityBadgeClass,
  tierBadgeClass,
  tierLabel,
  toNumber,
} from '@/lib/format'
import { Link, useRouter } from '@/lib/router'

type ProjectCriticalityTier = components['schemas']['ProjectCriticalityTier']

const PAGE_SIZE = 25

export function ProjectsDashboardPage() {
  const auth = useAuth()
  const { navigate } = useRouter()

  const [searchInput, setSearchInput] = useState('')
  const [submittedSearch, setSubmittedSearch] = useState('')
  const [teamInput, setTeamInput] = useState('')
  const [submittedTeam, setSubmittedTeam] = useState('')
  const [groupId, setGroupId] = useState('')
  const [tier, setTier] = useState<'' | ProjectCriticalityTier>('')
  const [origin, setOrigin] = useState('')
  const [vendorInput, setVendorInput] = useState('')
  const [submittedVendor, setSubmittedVendor] = useState('')
  const [includeArchived, setIncludeArchived] = useState(false)
  const [page, setPage] = useState(1)

  const [createModalOpen, setCreateModalOpen] = useState(false)
  const [groupsModalOpen, setGroupsModalOpen] = useState(false)

  const groupsQuery = useQuery({
    queryKey: ['project-groups'],
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/project-groups')
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load product groups'))
      }
      return data
    },
  })

  const projectsQuery = useQuery({
    queryKey: [
      'projects',
      {
        search: submittedSearch,
        team: submittedTeam,
        groupId,
        tier,
        origin,
        vendor: submittedVendor,
        includeArchived,
        page,
        pageSize: PAGE_SIZE,
      },
    ],
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/projects', {
        params: {
          query: {
            search: submittedSearch || undefined,
            team: submittedTeam || undefined,
            groupId: groupId || undefined,
            tier: tier || undefined,
            origin: origin || undefined,
            vendor: submittedVendor || undefined,
            includeArchived: includeArchived || undefined,
            page,
            pageSize: PAGE_SIZE,
          },
        },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load projects'))
      }
      return data
    },
  })

  const items = projectsQuery.data?.items ?? []
  const totalCount = toNumber(projectsQuery.data?.totalCount)
  const totalPages = Math.max(1, Math.ceil(totalCount / PAGE_SIZE))

  const pageCritical = items.reduce((sum, p) => sum + toNumber(p.openFindings.critical), 0)
  const pageHigh = items.reduce((sum, p) => sum + toNumber(p.openFindings.high), 0)
  const pageOpenTotal = items.reduce((sum, p) => sum + toNumber(p.openFindings.total), 0)
  const pageDeps = items.reduce((sum, p) => sum + toNumber(p.dependencyCount), 0)

  const hasActiveFilters = Boolean(
    submittedSearch || submittedTeam || groupId || tier || origin || submittedVendor || includeArchived,
  )

  function clearFilters() {
    setSearchInput('')
    setSubmittedSearch('')
    setTeamInput('')
    setSubmittedTeam('')
    setGroupId('')
    setTier('')
    setOrigin('')
    setVendorInput('')
    setSubmittedVendor('')
    setIncludeArchived(false)
    setPage(1)
  }

  return (
    <div className="space-y-6">
      {/* KPI summary cards */}
      <div data-tour="projects.totals" className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardDescription>Tracked Projects</CardDescription>
            <FolderGit2 className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <p className="text-2xl font-bold">{projectsQuery.isPending ? '—' : totalCount}</p>
            <p className="mt-1 text-xs text-muted-foreground">
              {includeArchived ? 'Including archived projects' : 'Active repositories'}
            </p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardDescription>Open Findings (Page)</CardDescription>
            <ShieldAlert className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <p className="text-2xl font-bold">{projectsQuery.isPending ? '—' : pageOpenTotal}</p>
            <p className="mt-1 text-xs text-muted-foreground">Across visible projects</p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardDescription>Critical / High Open</CardDescription>
            <ShieldAlert className="h-4 w-4 text-destructive" />
          </CardHeader>
          <CardContent>
            <p className="text-2xl font-bold">
              {projectsQuery.isPending ? '—' : `${pageCritical} / ${pageHigh}`}
            </p>
            <p className="mt-1 text-xs text-muted-foreground">Immediate triage priority</p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardDescription>Tracked Dependencies</CardDescription>
            <Package className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <p className="text-2xl font-bold">{projectsQuery.isPending ? '—' : pageDeps}</p>
            <p className="mt-1 text-xs text-muted-foreground">Default-branch SBOM packages</p>
          </CardContent>
        </Card>
      </div>

      {/* Projects list card */}
      <Card>
        <CardHeader data-tour="projects.filters" className="space-y-4">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <CardTitle>Projects</CardTitle>
              <CardDescription>
                Manage repositories, product groups, criticality tiers, SBOMs, and CI onboarding.
              </CardDescription>
            </div>
            {auth.isAdmin && (
              <div className="flex flex-wrap gap-2">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => setGroupsModalOpen(true)}
                >
                  <FolderKanban className="mr-1.5 h-4 w-4" />
                  Product Groups
                </Button>
                <Button type="button" size="sm" onClick={() => setCreateModalOpen(true)}>
                  <Plus className="mr-1.5 h-4 w-4" />
                  New Project
                </Button>
              </div>
            )}
          </div>

          <form
            className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4"
            onSubmit={(e) => {
              e.preventDefault()
              setSubmittedSearch(searchInput.trim())
              setSubmittedTeam(teamInput.trim())
              setSubmittedVendor(vendorInput.trim())
              setPage(1)
            }}
          >
            <div className="relative lg:col-span-2">
              <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
              <Input
                value={searchInput}
                onChange={(e) => setSearchInput(e.target.value)}
                placeholder="Search name or slug…"
                className="pl-8"
              />
            </div>

            <Select
              aria-label="Filter by product group"
              value={groupId}
              onChange={(e) => {
                setGroupId(e.target.value)
                setPage(1)
              }}
            >
              <option value="">All product groups</option>
              {(groupsQuery.data ?? []).map((g) => (
                <option key={g.id} value={g.id}>
                  {g.name} ({toNumber(g.projectCount)})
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

            <Input
              value={teamInput}
              onChange={(e) => setTeamInput(e.target.value)}
              placeholder="Owner team…"
            />

            <Select
              aria-label="Filter by origin"
              value={origin}
              onChange={(e) => {
                setOrigin(e.target.value)
                setPage(1)
              }}
            >
              <option value="">All origins</option>
              <option value="first-party">First party</option>
              <option value="third-party">Third party</option>
            </Select>

            <Input
              aria-label="Filter by vendor"
              value={vendorInput}
              onChange={(e) => setVendorInput(e.target.value)}
              placeholder="Vendor…"
            />

            <div className="flex items-center gap-2">
              <Button type="submit" variant="secondary" className="flex-1">
                Apply
              </Button>
              {hasActiveFilters && (
                <Button type="button" variant="ghost" size="sm" onClick={clearFilters}>
                  Clear
                </Button>
              )}
            </div>
          </form>

          <div className="flex items-center justify-between text-xs text-muted-foreground">
            <label className="inline-flex cursor-pointer items-center gap-2">
              <input
                type="checkbox"
                checked={includeArchived}
                onChange={(e) => {
                  setIncludeArchived(e.target.checked)
                  setPage(1)
                }}
                className="h-3.5 w-3.5 rounded border-input accent-primary"
              />
              <span>Show archived projects</span>
            </label>
            {hasActiveFilters && <span>Filtered view ({totalCount} matching)</span>}
          </div>
        </CardHeader>

        <CardContent data-tour="projects.table">
          {projectsQuery.isPending ? (
            <p className="py-10 text-center text-sm text-muted-foreground">Loading projects…</p>
          ) : projectsQuery.isError ? (
            <div className="rounded-md border border-destructive/30 bg-destructive/5 p-4 text-sm text-destructive">
              {projectsQuery.error instanceof Error
                ? projectsQuery.error.message
                : 'Failed to load projects'}
            </div>
          ) : items.length === 0 ? (
            <div className="flex flex-col items-center justify-center gap-2 py-12 text-center">
              <FolderGit2 className="h-10 w-10 text-muted-foreground/50" />
              <p className="text-sm font-medium">
                {hasActiveFilters ? 'No projects match the current filters' : 'No projects yet'}
              </p>
              <p className="max-w-md text-xs text-muted-foreground">
                {hasActiveFilters ? (
                  'Try widening your search, group, tier, or archived filter.'
                ) : (
                  <>
                    Create a project upfront for CI onboarding, or push a scan via{' '}
                    <code className="rounded bg-muted px-1 py-0.5">POST /api/v1/scans</code> from
                    Tromba CLI.
                  </>
                )}
              </p>
              {auth.isAdmin && !hasActiveFilters && (
                <Button
                  type="button"
                  size="sm"
                  className="mt-2"
                  onClick={() => setCreateModalOpen(true)}
                >
                  <Plus className="mr-1.5 h-4 w-4" />
                  Create First Project
                </Button>
              )}
            </div>
          ) : (
            <>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Project</TableHead>
                    <TableHead>Group / Owner</TableHead>
                    <TableHead>Last Scan</TableHead>
                    <TableHead>Dependencies</TableHead>
                    <TableHead>Open Findings</TableHead>
                    <TableHead className="text-right">Details</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {items.map((project) => {
                    const critical = toNumber(project.openFindings.critical)
                    const high = toNumber(project.openFindings.high)
                    const medium = toNumber(project.openFindings.medium)
                    const low = toNumber(project.openFindings.low)
                    const totalOpen = toNumber(project.openFindings.total)

                    return (
                      <TableRow
                        key={project.id}
                        className={project.isArchived ? 'opacity-65' : undefined}
                      >
                        <TableCell>
                          <div className="space-y-1">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <Link
                                to={`/projects/${project.id}`}
                                className="font-semibold text-foreground hover:underline"
                              >
                                {project.name}
                              </Link>
                              <Badge
                                variant="outline"
                                className={tierBadgeClass(project.criticalityTier)}
                              >
                                {tierLabel(project.criticalityTier)}
                              </Badge>
                              <VendorBadge project={project} />
                              {project.isArchived && (
                                <Badge variant="secondary" className="gap-1">
                                  <Archive className="h-3 w-3" />
                                  Archived
                                </Badge>
                              )}
                              <AssessmentBadge
                                status={project.assessmentStatus}
                                reportView={project.assessmentReportView}
                                incomplete={project.assessmentIncomplete}
                              />
                            </div>
                            <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                              <span className="font-mono">{project.slug}</span>
                              <span>•</span>
                              <span className="inline-flex items-center gap-1">
                                <GitBranch className="h-3 w-3" />
                                {project.defaultBranch}
                              </span>
                            </div>
                            {project.tags.length > 0 && (
                              <div className="flex flex-wrap items-center gap-1 pt-0.5">
                                {project.tags.slice(0, 4).map((tag) => (
                                  <span
                                    key={tag}
                                    className="inline-flex items-center gap-0.5 rounded bg-muted px-1.5 py-0.5 text-[10px] font-medium text-muted-foreground"
                                  >
                                    <Tag className="h-2.5 w-2.5" />
                                    {tag}
                                  </span>
                                ))}
                                {project.tags.length > 4 && (
                                  <span className="text-[10px] text-muted-foreground">
                                    +{project.tags.length - 4}
                                  </span>
                                )}
                              </div>
                            )}
                          </div>
                        </TableCell>

                        <TableCell className="text-xs">
                          <div className="space-y-0.5">
                            {project.groupName ? (
                              <p className="font-medium text-foreground">{project.groupName}</p>
                            ) : (
                              <p className="text-muted-foreground">Ungrouped</p>
                            )}
                            {project.ownerTeam && (
                              <p className="inline-flex items-center gap-1 text-muted-foreground">
                                <Users className="h-3 w-3" />
                                {project.ownerTeam}
                              </p>
                            )}
                          </div>
                        </TableCell>

                        <TableCell>
                          {project.latestScan ? (
                            <div className="space-y-0.5 text-xs">
                              <div className="flex items-center gap-1.5">
                                <Badge variant="secondary">{project.latestScan.source}</Badge>
                                <span className="font-mono text-muted-foreground">
                                  {project.latestScan.branch}
                                </span>
                                <span className="font-mono text-muted-foreground">
                                  @{project.latestScan.commitSha.slice(0, 7)}
                                </span>
                              </div>
                              <p className="text-muted-foreground">
                                {formatDateTime(project.latestScan.scannedAt)}
                              </p>
                            </div>
                          ) : (
                            <span className="text-xs text-muted-foreground">No scans</span>
                          )}
                        </TableCell>

                        <TableCell className="font-mono text-sm">
                          {toNumber(project.dependencyCount)}
                        </TableCell>

                        <TableCell>
                          {totalOpen === 0 && toNumber(project.dependencyCount) === 0 ? (
                            <Badge
                              variant="outline"
                              className={NO_DATA_BADGE_CLASS}
                              title="The portal has no packages for this project, so it cannot tell whether it is clean."
                            >
                              No data
                            </Badge>
                          ) : totalOpen === 0 ? (
                            <Badge
                              variant="outline"
                              className="border-emerald-200 bg-emerald-50 text-emerald-700"
                            >
                              Clean
                            </Badge>
                          ) : (
                            <div className="flex flex-wrap gap-1">
                              {critical > 0 && (
                                <Badge variant="outline" className={severityBadgeClass('Critical')}>
                                  {critical} Crit
                                </Badge>
                              )}
                              {high > 0 && (
                                <Badge variant="outline" className={severityBadgeClass('High')}>
                                  {high} High
                                </Badge>
                              )}
                              {medium > 0 && (
                                <Badge variant="outline" className={severityBadgeClass('Medium')}>
                                  {medium} Med
                                </Badge>
                              )}
                              {low > 0 && (
                                <Badge variant="outline" className={severityBadgeClass('Low')}>
                                  {low} Low
                                </Badge>
                              )}
                            </div>
                          )}
                        </TableCell>

                        <TableCell className="text-right">
                          <Link
                            to={`/projects/${project.id}`}
                            className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline"
                          >
                            Inspect
                            <ArrowRight className="h-3.5 w-3.5" />
                          </Link>
                        </TableCell>
                      </TableRow>
                    )
                  })}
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
      </Card>

      <ProjectFormModal
        open={createModalOpen}
        editing={null}
        onClose={() => setCreateModalOpen(false)}
        onSaved={(created) => {
          navigate(`/projects/${created.id}`)
        }}
      />

      <ProjectGroupsModal open={groupsModalOpen} onClose={() => setGroupsModalOpen(false)} />
    </div>
  )
}
