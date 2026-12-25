import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { FileUp, GitCompare } from 'lucide-react'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { ScanAssessmentLine } from '@/features/assessment/Assessment'
import { SbomImportModal } from '@/features/projects/SbomImportModal'
import { ScanDiffCard } from '@/features/projects/ScanDiffCard'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { formatDateTime, toNumber } from '@/lib/format'
import { useUrlParam } from '@/lib/router'

type ProjectDetailResponse = components['schemas']['ProjectDetailResponse']
type ScanImportInfo = components['schemas']['ScanImportInfo']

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
  const [selectedScanId, setSelectedScanId] = useUrlParam('compare')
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

  const scans = scansQuery.data?.items ?? []

  return (
    <div className="space-y-6">
      {selectedScanId && (
        <ScanDiffCard
          key={selectedScanId}
          projectId={projectId}
          scanId={selectedScanId}
          onClose={() => setSelectedScanId(null)}
        />
      )}

      <Card data-tour="project.scan-history">
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div>
            <CardTitle>Scan History</CardTitle>
            <CardDescription>
              CI, ActiveScan, and SBOM import runs recorded for this project. Compare shows what a scan adds to or removes from the protected branch.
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
