import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { ArrowRight, FolderGit2, GitBranch, Package, Search, ShieldAlert } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { formatDateTime, severityBadgeClass, toNumber } from '@/lib/format'
import { Link } from '@/lib/router'

const PAGE_SIZE = 25

export function ProjectsDashboardPage() {
  const [searchInput, setSearchInput] = useState('')
  const [submittedSearch, setSubmittedSearch] = useState('')
  const [page, setPage] = useState(1)

  const projectsQuery = useQuery({
    queryKey: ['projects', { search: submittedSearch, page, pageSize: PAGE_SIZE }],
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/projects', {
        params: {
          query: {
            search: submittedSearch || undefined,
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

  return (
    <div className="space-y-6">
      {/* KPI summary cards */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardDescription>Tracked Projects</CardDescription>
            <FolderGit2 className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <p className="text-2xl font-bold">{projectsQuery.isPending ? '—' : totalCount}</p>
            <p className="mt-1 text-xs text-muted-foreground">Active repositories with scans</p>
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
        <CardHeader className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <CardTitle>Projects</CardTitle>
            <CardDescription>
              Select a project to inspect its latest scan, open findings, and license breakdown.
            </CardDescription>
          </div>
          <form
            className="flex w-full gap-2 sm:w-auto"
            onSubmit={(e) => {
              e.preventDefault()
              setSubmittedSearch(searchInput.trim())
              setPage(1)
            }}
          >
            <div className="relative flex-1 sm:w-64">
              <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
              <Input
                value={searchInput}
                onChange={(e) => setSearchInput(e.target.value)}
                placeholder="Filter by name or slug…"
                className="pl-8"
              />
            </div>
            <Button type="submit" variant="secondary">
              Search
            </Button>
            {submittedSearch && (
              <Button
                type="button"
                variant="ghost"
                onClick={() => {
                  setSearchInput('')
                  setSubmittedSearch('')
                  setPage(1)
                }}
              >
                Clear
              </Button>
            )}
          </form>
        </CardHeader>

        <CardContent>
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
                {submittedSearch ? `No projects match "${submittedSearch}"` : 'No projects scanned yet'}
              </p>
              <p className="max-w-md text-xs text-muted-foreground">
                Push a scan via <code className="rounded bg-muted px-1 py-0.5">POST /api/v1/scans</code>{' '}
                from your CI pipeline to populate the inventory.
              </p>
            </div>
          ) : (
            <>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Project</TableHead>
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
                      <TableRow key={project.id}>
                        <TableCell>
                          <div className="space-y-0.5">
                            <Link
                              to={`/projects/${project.id}`}
                              className="font-semibold text-foreground hover:underline"
                            >
                              {project.name}
                            </Link>
                            <div className="flex items-center gap-2 text-xs text-muted-foreground">
                              <span className="font-mono">{project.slug}</span>
                              <span>•</span>
                              <span className="inline-flex items-center gap-1">
                                <GitBranch className="h-3 w-3" />
                                {project.defaultBranch}
                              </span>
                            </div>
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
                          {totalOpen === 0 ? (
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
    </div>
  )
}
