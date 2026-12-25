import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { ArrowDownRight, ArrowUpRight, Flame, GitCompare } from 'lucide-react'
import type { components } from '@/api/schema'
import { CopyLinkButton } from '@/components/CopyLinkButton'
import { ReferenceLinks } from '@/components/ReferenceLinks'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ReachabilityBadge } from '@/features/findings/Reachability'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { formatDateTime, severityBadgeClass, toNumber } from '@/lib/format'

type ScanDiffResponse = components['schemas']['ScanDiffResponse']
type ScanDiffFinding = components['schemas']['ScanDiffFinding']

const COLLAPSED_COUNT = 20

function DeltaTile({ label, value, neutral = false }: { label: string; value: number; neutral?: boolean }) {
  const color = value === 0 || neutral ? 'text-muted-foreground' : value > 0 ? 'text-destructive' : 'text-emerald-700'
  return (
    <div className="rounded-md border bg-muted/30 p-3 text-center">
      <p className="text-xs text-muted-foreground">{label}</p>
      <p className={`mt-1 inline-flex items-center gap-0.5 font-mono text-xs font-semibold ${color}`}>
        {value > 0 && <ArrowUpRight className="h-3.5 w-3.5" />}
        {value < 0 && <ArrowDownRight className="h-3.5 w-3.5" />}
        {value > 0 ? `+${value}` : value}
      </p>
    </div>
  )
}

function FindingList({ title, hint, empty, findings }: {
  title: string
  hint?: string
  empty: string
  findings: ScanDiffFinding[]
}) {
  const [showAll, setShowAll] = useState(false)
  const visible = showAll ? findings : findings.slice(0, COLLAPSED_COUNT)
  return (
    <section className="space-y-2">
      <h4 className="text-sm font-semibold">
        {title} ({findings.length})
      </h4>
      {hint && findings.length > 0 && <p className="text-xs text-amber-800">{hint}</p>}
      {findings.length === 0 && <p className="text-xs text-muted-foreground">{empty}</p>}
      <ul className="space-y-1.5">
        {visible.map((f) => (
          <li
            key={`${f.ecosystem}/${f.packageName}@${f.packageVersion}/${f.externalId}`}
            className="flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2 text-xs"
          >
            <div className="flex min-w-0 flex-wrap items-center gap-2">
              <Badge variant="outline" className={severityBadgeClass(f.severity)}>
                {f.severity}
              </Badge>
              {f.isKev && (
                <Badge
                  variant="outline"
                  className="gap-1 border-red-300 bg-red-50 text-red-700"
                  title="CISA Known Exploited Vulnerability"
                >
                  <Flame className="h-3 w-3" />
                  KEV
                </Badge>
              )}
              <span className="font-mono font-semibold">
                <ReferenceLinks id={f.externalId} license={f.type === 'License'} />
              </span>
              <span className="font-mono text-muted-foreground [overflow-wrap:anywhere]">
                {f.packageName}@{f.packageVersion}
              </span>
              <ReachabilityBadge reachability={f.reachability} isKev={f.isKev} />
              {f.isSuppressed && <Badge variant="secondary">Suppressed</Badge>}
            </div>
            <span className="text-muted-foreground">Fix: {f.fixedVersion ?? 'None'}</span>
          </li>
        ))}
      </ul>
      {findings.length > COLLAPSED_COUNT && (
        <Button type="button" variant="outline" size="sm" onClick={() => setShowAll((v) => !v)}>
          {showAll ? `Show first ${COLLAPSED_COUNT}` : `Show all ${findings.length}`}
        </Button>
      )}
    </section>
  )
}

function scanLabel(scan: ScanDiffResponse['currentScan']): string {
  return scan.source === 'ActiveScan'
    ? `active scan of ${scan.branch}`
    : `${scan.branch} @${scan.commitSha.slice(0, 7)}`
}

function describeBaseline({ currentScan, baselineScan }: ScanDiffResponse): string {
  if (!baselineScan) {
    return currentScan.source === 'ActiveScan'
      ? 'First active scan of this project, so there is nothing to compare with.'
      : 'No earlier complete CI scan of a protected branch covers the same folder, so there is nothing to compare with.'
  }
  return `Compared with ${baselineScan.source === 'ActiveScan' ? 'the ' : ''}${scanLabel(baselineScan)} from ${formatDateTime(baselineScan.scannedAt)}.`
}

function DiffFindings({ diff }: { diff: ScanDiffResponse }) {
  const { currentScan, baselineScan, findingLists, introducedFindings, resolvedFindings } = diff

  if (findingLists === 'CurrentNotStored' || findingLists === 'BaselineNotStored') {
    return (
      <p className="rounded-md border border-amber-300 bg-amber-50 p-3 text-xs text-amber-900">
        {findingLists === 'CurrentNotStored'
          ? currentScan.source === 'SbomImport'
            ? 'No finding list is stored for this scan: an SBOM import only brings packages.'
            : 'No finding list is stored for this scan, so new and resolved findings cannot be named. Scans uploaded from now on have one.'
          : `No finding list is stored for the ${baselineScan?.branch ?? 'baseline'} scan it is compared with, so new and resolved findings cannot be named. The next CI scan of a protected branch fixes this for later scans.`}
      </p>
    )
  }

  if (currentScan.source === 'ActiveScan') {
    return (
      <FindingList
        title="First reported by this scan"
        empty="Every finding this scan reported was already known to the project, from a CI scan or an earlier active scan."
        findings={introducedFindings}
      />
    )
  }

  if (!baselineScan) {
    return <FindingList title="Findings in this scan" empty="This scan reported no findings." findings={introducedFindings} />
  }

  return (
    <div className="space-y-5">
      <FindingList
        title="New findings"
        hint={
          baselineScan.assessment?.incomplete
            ? 'The scan it is compared with was incomplete, so some of these may not be new.'
            : undefined
        }
        empty={`No findings that ${baselineScan.branch} did not already have.`}
        findings={introducedFindings}
      />
      <FindingList
        title={currentScan.assessment?.incomplete ? 'Not listed by this scan' : 'Resolved findings'}
        hint={currentScan.assessment?.incomplete ? 'This scan was incomplete, so these are not confirmed as fixed.' : undefined}
        empty={`Every finding of ${baselineScan.branch} is still there.`}
        findings={resolvedFindings}
      />
    </div>
  )
}

export function ScanDiffCard({ projectId, scanId, onClose }: { projectId: string; scanId: string; onClose: () => void }) {
  const query = useQuery({
    queryKey: ['projects', projectId, 'scans', scanId, 'diff'],
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/projects/{id}/scans/{scanId}/diff', {
        params: { path: { id: projectId, scanId } },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to compare scans'))
      }
      return data
    },
  })
  const diff = query.data

  return (
    <Card data-tour="project.scan-diff" className="border-primary/30">
      <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 pb-3">
        <div className="min-w-0">
          <CardTitle className="flex flex-wrap items-center gap-2 text-base [overflow-wrap:anywhere]">
            <GitCompare className="h-4 w-4 shrink-0 text-primary" />
            {diff ? `Scan Diff · ${scanLabel(diff.currentScan)}` : 'Scan Diff'}
          </CardTitle>
          {diff && <CardDescription>{describeBaseline(diff)}</CardDescription>}
        </div>
        <div className="flex items-center gap-2">
          <CopyLinkButton path={`/projects/${projectId}?tab=scans&compare=${scanId}`} />
          <Button variant="ghost" size="sm" onClick={onClose}>
            Close Diff
          </Button>
        </div>
      </CardHeader>
      <CardContent className="space-y-4">
        {query.isPending && <p className="text-sm text-muted-foreground">Comparing scans…</p>}
        {query.isError && (
          <div className="rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive">
            {query.error instanceof Error ? query.error.message : 'Failed to compare scans'}
          </div>
        )}
        {diff && (
          <>
            {diff.baselineScan && (
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                <DeltaTile label="Packages" value={toNumber(diff.delta.totalPackagesDelta)} neutral />
                <DeltaTile label="Total findings" value={toNumber(diff.delta.totalFindingsDelta)} />
                <DeltaTile label="Critical" value={toNumber(diff.delta.criticalDelta)} />
                <DeltaTile label="High" value={toNumber(diff.delta.highDelta)} />
              </div>
            )}
            <DiffFindings diff={diff} />
          </>
        )}
      </CardContent>
    </Card>
  )
}
