import { ReferenceLinks } from '@/components/ReferenceLinks'
import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { ArrowDownRight, ArrowUpRight, FileUp, GitCompare } from 'lucide-react'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { ScanAssessmentLine } from '@/features/assessment/Assessment'
import { SbomImportModal } from '@/features/projects/SbomImportModal'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { formatDateTime, severityBadgeClass, toNumber } from '@/lib/format'

type ProjectDetailResponse = components['schemas']['ProjectDetailResponse']
type ScanImportInfo = components['schemas']['ScanImportInfo']

function DeltaBadge({ value, invertColor = false }: { value: number; invertColor?: boolean }) {
  if (value === 0) {
    return <span className="font-mono text-xs text-muted-foreground">0</span>
  }
  const positive = value > 0
  const bad = invertColor ? !positive : positive
  return (
    <span
      className={`inline-flex items-center gap-0.5 font-mono text-xs font-semibold ${
        bad ? 'text-destructive' : 'text-emerald-700'
      }`}
    >
      {positive ? <ArrowUpRight className="h-3.5 w-3.5" /> : <ArrowDownRight className="h-3.5 w-3.5" />}
      {positive ? `+${value}` : value}
    </span>
  )
}

function formatImportTooltip(info: ScanImportInfo): string {
  const parts = [`${info.format} ${info.specVersion}`]
  if (info.generator) parts.push(`Generator: ${info.generator}`)
  if (info.fileName) parts.push(`File: ${info.fileName}`)
  parts.push(`SHA-256: ${info.sha256.slice(0, 12)}`)
  return parts.join(' | ')
}

export function ProjectScansTab({
  project,
  onViewDependencies,
}: {
  project: ProjectDetailResponse
  onViewDependencies?: () => void
}) {
  const auth = useAuth()
  const projectId = project.id
  const [selectedScanId, setSelectedScanId] = useState<string | null>(null)
  const [importModalOpen, setImportModalOpen] = useState(false)

  const scansQuery = useQuery({
    queryKey: ['projects', projectId, 'scans', { page: 1, pageSize: 30 }],
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/projects/{id}/scans', {
        params: {
          path: { id: projectId },
          query: { page: 1, pageSize: 30 },
        },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load scans'))
      }
      return data
    },
  })

  const diffQuery = useQuery({
    queryKey: ['projects', projectId, 'scans', selectedScanId, 'diff'],
    enabled: Boolean(selectedScanId),
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/projects/{id}/scans/{scanId}/diff', {
        params: { path: { id: projectId, scanId: selectedScanId! } },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load scan diff'))
      }
      return data
    },
  })

  const scans = scansQuery.data?.items ?? []

  return (
    <div className="space-y-6">
      {selectedScanId && diffQuery.data && (
        <Card className="border-primary/30">
          <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 pb-3">
            <div>
              <CardTitle className="flex items-center gap-2 text-base">
                <GitCompare className="h-4 w-4 text-primary" />
                Scan Diff · {diffQuery.data.currentScan.branch} @
                {diffQuery.data.currentScan.commitSha.slice(0, 7)}
              </CardTitle>
              <CardDescription>
                {diffQuery.data.baselineScan
                  ? `Compared against previous scan on ${diffQuery.data.baselineScan.branch} (${formatDateTime(diffQuery.data.baselineScan.scannedAt)})`
                  : 'Initial scan for this project (no previous scan baseline).'}
              </CardDescription>
            </div>
            <Button variant="ghost" size="sm" onClick={() => setSelectedScanId(null)}>
              Close Diff
            </Button>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              <div className="rounded-md border bg-muted/30 p-3 text-center">
                <p className="text-xs text-muted-foreground">Packages Delta</p>
                <div className="mt-1">
                  <DeltaBadge value={toNumber(diffQuery.data.delta.totalPackagesDelta)} invertColor={false} />
                </div>
              </div>
              <div className="rounded-md border bg-muted/30 p-3 text-center">
                <p className="text-xs text-muted-foreground">Total Findings</p>
                <div className="mt-1">
                  <DeltaBadge value={toNumber(diffQuery.data.delta.totalFindingsDelta)} />
                </div>
              </div>
              <div className="rounded-md border bg-muted/30 p-3 text-center">
                <p className="text-xs text-muted-foreground">Critical Delta</p>
                <div className="mt-1">
                  <DeltaBadge value={toNumber(diffQuery.data.delta.criticalDelta)} />
                </div>
              </div>
              <div className="rounded-md border bg-muted/30 p-3 text-center">
                <p className="text-xs text-muted-foreground">High Delta</p>
                <div className="mt-1">
                  <DeltaBadge value={toNumber(diffQuery.data.delta.highDelta)} />
                </div>
              </div>
            </div>

            {diffQuery.data.introducedFindings.length > 0 && (
              <div className="space-y-2">
                <p className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                  Newly Introduced Findings ({diffQuery.data.introducedFindings.length})
                </p>
                <div className="space-y-1.5">
                  {diffQuery.data.introducedFindings.map((f) => (
                    <div
                      key={f.id}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2 text-xs"
                    >
                      <div className="flex items-center gap-2">
                        <Badge variant="outline" className={severityBadgeClass(f.severity)}>
                          {f.severity}
                        </Badge>
                        <span className="font-mono font-semibold"><ReferenceLinks id={f.externalId} license={f.type === 'License'} /></span>
                        <span className="font-mono text-muted-foreground">
                          {f.packageName}@{f.packageVersion}
                        </span>
                      </div>
                      <span className="text-muted-foreground">
                        Fix: {f.fixedVersion ?? 'None'}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div>
            <CardTitle>Scan History</CardTitle>
            <CardDescription>
              CI, ActiveScan, and SBOM import runs recorded for this project. Click Compare to inspect deltas.
            </CardDescription>
          </div>
          {auth.isAdmin && (
            <Button
              type="button"
              size="sm"
              disabled={project.isArchived}
              title={project.isArchived ? 'Unarchive the project to import an SBOM.' : undefined}
              onClick={() => setImportModalOpen(true)}
            >
              <FileUp className="mr-1.5 h-4 w-4" />
              Import SBOM
            </Button>
          )}
        </CardHeader>
        <CardContent>
          {scansQuery.isPending ? (
            <p className="py-8 text-center text-sm text-muted-foreground">Loading scans…</p>
          ) : scans.length === 0 ? (
            <p className="py-8 text-center text-sm text-muted-foreground">No scans recorded yet.</p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Scanned At</TableHead>
                  <TableHead>Source</TableHead>
                  <TableHead>Branch / Commit</TableHead>
                  <TableHead>Packages</TableHead>
                  <TableHead>Findings</TableHead>
                  <TableHead className="text-right">Diff</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {scans.map((scan) => (
                  <TableRow key={scan.id}>
                    <TableCell className="text-xs">{formatDateTime(scan.scannedAt)}</TableCell>
                    <TableCell>
                      {scan.source === 'SbomImport' ? (
                        <div className="space-y-1">
                          <Badge
                            variant="outline"
                            className="border-sky-200 bg-sky-50 text-sky-800"
                            title={scan.import ? formatImportTooltip(scan.import) : undefined}
                          >
                            SBOM import
                          </Badge>
                          {scan.import && (
                            <p className="text-[11px] text-muted-foreground">
                              {scan.import.format} {scan.import.specVersion}
                              {scan.import.generator ? ` · ${scan.import.generator}` : ''}
                              {scan.import.fileName ? ` · ${scan.import.fileName}` : ''} ·{' '}
                              <span className="font-mono">{scan.import.sha256.slice(0, 12)}</span>
                            </p>
                          )}
                        </div>
                      ) : (
                        <Badge variant="secondary">{scan.source}</Badge>
                      )}
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      {scan.branch}{' '}
                      <span className="text-muted-foreground">@{scan.commitSha.slice(0, 7)}</span>
                    </TableCell>
                    <TableCell className="text-xs">
                      {toNumber(scan.summary.totalPackages)} (
                      {toNumber(scan.summary.directPackages)} direct)
                      {toNumber(scan.summary.devPackages) + toNumber(scan.summary.testPackages) > 0 && (
                        <p className="text-muted-foreground">
                          {toNumber(scan.summary.devPackages)} dev, {toNumber(scan.summary.testPackages)} test
                          {toNumber(scan.summary.excludedPackages) > 0 && `, ${toNumber(scan.summary.excludedPackages)} excluded`}
                        </p>
                      )}
                    </TableCell>
                    <TableCell className="text-xs">
                      {toNumber(scan.summary.totalFindings)} total (
                      {toNumber(scan.summary.criticalFindings)} crit,{' '}
                      {toNumber(scan.summary.highFindings)} high)
                      {toNumber(scan.summary.unconfirmedFindings) > 0 && (
                        <p className="text-amber-800">{toNumber(scan.summary.unconfirmedFindings)} held open, unconfirmed</p>
                      )}
                      <ScanAssessmentLine assessment={scan.assessment} />
                    </TableCell>
                    <TableCell className="text-right">
                      <Button
                        size="sm"
                        variant={selectedScanId === scan.id ? 'default' : 'outline'}
                        onClick={() => setSelectedScanId(scan.id)}
                      >
                        <GitCompare className="h-3.5 w-3.5" />
                        Compare
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
      <SbomImportModal
        open={importModalOpen}
        project={project}
        onClose={() => setImportModalOpen(false)}
        onViewDependencies={onViewDependencies}
      />
    </div>
  )
}
