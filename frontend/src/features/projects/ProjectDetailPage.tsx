import { useQuery } from '@tanstack/react-query'
import { ArrowLeft, ExternalLink, GitBranch, GitCommitHorizontal, Package, Scale } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { ProjectFindingsTable } from '@/features/findings/ProjectFindingsTable'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { formatDateTime, severityBadgeClass, toNumber } from '@/lib/format'
import { Link } from '@/lib/router'

export function ProjectDetailPage({ projectId }: { projectId: string }) {
  const detailQuery = useQuery({
    queryKey: ['projects', projectId],
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/projects/{id}', {
        params: { path: { id: projectId } },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load project detail'))
      }
      return data
    },
  })

  const scansQuery = useQuery({
    queryKey: ['projects', projectId, 'scans', { page: 1, pageSize: 10 }],
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/projects/{id}/scans', {
        params: {
          path: { id: projectId },
          query: { page: 1, pageSize: 10 },
        },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load project scans'))
      }
      return data
    },
  })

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

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="space-y-1">
          <Link
            to="/projects"
            className="inline-flex items-center gap-1.5 text-xs font-medium text-muted-foreground hover:text-foreground"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            Projects
          </Link>
          <h2 className="text-2xl font-bold tracking-tight">{project.name}</h2>
          <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
            <span className="font-mono">{project.slug}</span>
            <span>•</span>
            <span className="inline-flex items-center gap-1">
              <GitBranch className="h-3.5 w-3.5" />
              Default: <strong className="font-mono text-foreground">{project.defaultBranch}</strong>
            </span>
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
        </div>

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
      </div>

      {/* Top overview row: Last Scan Status + License Breakdown */}
      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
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
                    <p className="text-lg font-bold">{toNumber(project.dependencyCount)}</p>
                    <p className="text-xs text-muted-foreground">Active Deps</p>
                  </div>
                  <div>
                    <p className="text-lg font-bold">+{toNumber(latestScan.summary.newFindings)}</p>
                    <p className="text-xs text-muted-foreground">New Findings</p>
                  </div>
                  <div>
                    <p className="text-lg font-bold">
                      {toNumber(latestScan.summary.resolvedFindings)}
                    </p>
                    <p className="text-xs text-muted-foreground">Resolved</p>
                  </div>
                </div>
              </>
            ) : (
              <p className="text-xs text-muted-foreground">
                Waiting for first scan from Tromba CLI.
              </p>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <Scale className="h-4 w-4 text-muted-foreground" />
              License Breakdown
            </CardTitle>
            <CardDescription>
              SPDX licenses across this project&apos;s SBOM and any active license policy findings.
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
                        <span className="font-mono font-semibold">{item.spdxId}</span>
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

      {/* Findings Table */}
      <ProjectFindingsTable projectId={projectId} />

      {/* Recent Scans Table */}
      <Card>
        <CardHeader>
          <CardTitle className="text-base">Recent Scans</CardTitle>
          <CardDescription>Last 10 CI and ActiveScan runs recorded for this project.</CardDescription>
        </CardHeader>
        <CardContent>
          {scansQuery.isPending ? (
            <p className="py-6 text-center text-xs text-muted-foreground">Loading scan history…</p>
          ) : scansQuery.isError ? (
            <p className="text-xs text-destructive">Failed to load scan history.</p>
          ) : (scansQuery.data?.items.length ?? 0) === 0 ? (
            <p className="py-6 text-center text-xs text-muted-foreground">No scans recorded.</p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Scanned At</TableHead>
                  <TableHead>Source</TableHead>
                  <TableHead>Branch / Commit</TableHead>
                  <TableHead>Packages</TableHead>
                  <TableHead>Findings</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {scansQuery.data.items.map((scan) => (
                  <TableRow key={scan.id}>
                    <TableCell className="text-xs">{formatDateTime(scan.scannedAt)}</TableCell>
                    <TableCell>
                      <Badge variant="secondary">{scan.source}</Badge>
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      {scan.branch}{' '}
                      <span className="text-muted-foreground">@{scan.commitSha.slice(0, 7)}</span>
                    </TableCell>
                    <TableCell className="text-xs">
                      {toNumber(scan.summary.totalPackages)} (
                      {toNumber(scan.summary.directPackages)} direct)
                    </TableCell>
                    <TableCell className="text-xs">
                      {toNumber(scan.summary.totalFindings)} total (
                      {toNumber(scan.summary.criticalFindings)} crit,{' '}
                      {toNumber(scan.summary.highFindings)} high)
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
