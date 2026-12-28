import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { REACHABILITY_LABELS } from '@/features/findings/Reachability'
import { Pager } from '@/features/licenses/package-approval-ui'
import { apiClient } from '@/lib/api-client'
import { formatDateOnly, formatDateTime, toNumber } from '@/lib/format'
import { Link, useUrlParam } from '@/lib/router'
import { OpenCaseDialog, type CaseStart } from './OpenCaseDialog'
import { caseLink, ErrorText, Loading, unwrap } from './compliance-ui'

const PAGE_SIZE = 25

type Schemas = components['schemas']

export function FindingLine({ finding, showProject = false }: { finding: Schemas['ExploitedFinding']; showProject?: boolean }) {
  return (
    <li className="space-y-0.5 [overflow-wrap:anywhere]">
      <Link to={`/findings?finding=${finding.findingId}`} className="font-medium text-primary hover:underline">
        {finding.packageName} {finding.packageVersion}
      </Link>
      <p className="text-xs text-muted-foreground">
        {showProject && `${finding.projectName} · `}
        {finding.status} · {finding.severity} · {finding.reachability ? REACHABILITY_LABELS[finding.reachability] : 'Reachability not analysed'}
      </p>
      {finding.suppressionReason && (
        <p className="text-xs text-muted-foreground">
          Suppressed as {finding.suppressionReason}: {finding.suppressionJustification}
        </p>
      )}
    </li>
  )
}

/** The part of a product that customers still have. It cannot be fixed, only followed by a new version. */
export function ReleaseLine({ release, showProduct = false }: { release: Schemas['AffectedRelease']; showProduct?: boolean }) {
  return (
    <li className="space-y-0.5 [overflow-wrap:anywhere]">
      <Link to={`/compliance?tab=releases&product=${release.productId}`} className="font-medium text-primary hover:underline">
        Release {release.version}{showProduct && ` of ${release.productName}`}
      </Link>
      <p className="text-xs text-muted-foreground">
        {release.packages.join(', ')} · supported until {formatDateOnly(release.supportEndsOn)}
        {release.isDevOnly && ' · only used for development or tests'}
        {!release.isCurrent && ' · not found any more by the last check'}
      </p>
    </li>
  )
}

function Assessment({ signal, onOpen }: { signal: Schemas['ExploitationSignalItem']; onOpen: (start: CaseStart) => void }) {
  if (signal.products.length === 0 && !signal.isUnassessed) {
    return <p className="text-xs text-muted-foreground">Nothing to assess: the affected release was withdrawn.</p>
  }
  if (signal.products.length === 0) {
    return <p className="text-xs text-muted-foreground">The project is in no product yet. <Link to="/compliance?tab=products" className="text-primary hover:underline">Products</Link></p>
  }
  return (
    <ul className="space-y-2">
      {signal.products.map((product) => (
        <li key={product.id} className="space-y-1 text-sm [overflow-wrap:anywhere]">
          <p>{product.name}</p>
          {product.caseId ? (
            <Link to={caseLink(product.caseId)} className="text-xs text-primary hover:underline">
              Case {toNumber(product.caseNumber)}{product.caseStatus === 'Closed' && ' (closed)'}
            </Link>
          ) : product.scope === 'OutOfScope' ? (
            <span className="text-xs text-muted-foreground">Out of scope</span>
          ) : (
            <Button type="button" variant="outline" size="sm" aria-label={`Open a case about ${signal.advisoryId} in ${product.name}`}
              onClick={() => onOpen({ productId: product.id, advisoryId: signal.advisoryId, title: `${signal.advisoryId} in ${product.name}` })}>
              Open a case
            </Button>
          )}
        </li>
      ))}
    </ul>
  )
}

function Signals({ projectId, unassessed }: { projectId: string | null; unassessed: boolean }) {
  const [page, setPage] = useState(1)
  const [starting, setStarting] = useState<CaseStart | null>(null)
  const query = useQuery({
    queryKey: ['exploitation-signals', projectId, unassessed, page],
    queryFn: () => unwrap(apiClient.GET('/api/v1/exploitation-signals', {
      params: { query: { projectId: projectId ?? undefined, unassessed, page, pageSize: PAGE_SIZE } },
    })),
  })

  if (query.isPending) return <Loading />
  if (query.isError) return <ErrorText error={query.error} />
  if (toNumber(query.data.totalCount) === 0) {
    return (
      <p className="py-10 text-center text-sm text-muted-foreground">
        {unassessed
          ? 'Nothing to assess: every exploited vulnerability has a case, or concerns only products that are out of scope.'
          : `No vulnerability of ${projectId ? 'this project' : 'your projects and releases'} is known to be exploited, as of the last check.`}
      </p>
    )
  }

  return (
    <>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Vulnerability</TableHead>
            <TableHead>Project</TableHead>
            <TableHead>Noticed</TableHead>
            <TableHead>Where it is used</TableHead>
            <TableHead>Assessment by product</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {query.data.items.map((signal) => (
            <TableRow key={signal.id} className="align-top">
              <TableCell className="space-y-1 whitespace-nowrap">
                <p className="font-mono text-xs font-semibold">{signal.advisoryId}</p>
                {signal.isUnassessed && <Badge variant="outline">Not assessed</Badge>}
              </TableCell>
              <TableCell className="text-sm [overflow-wrap:anywhere]">
                <Link to={`/projects/${signal.projectId}?tab=findings`} className="hover:underline">{signal.projectName}</Link>
              </TableCell>
              <TableCell className="space-y-1 text-xs text-muted-foreground">
                <p className="whitespace-nowrap">{formatDateTime(signal.raisedAt)}</p>
                {signal.isInitial && (
                  <Badge variant="outline" title="The portal found it on its first check. It may have been exploited for longer.">
                    First check
                  </Badge>
                )}
              </TableCell>
              <TableCell>
                {signal.findings.length + signal.releases.length === 0 ? (
                  <span className="text-xs text-muted-foreground">No finding any more</span>
                ) : (
                  <ul className="space-y-2">
                    {signal.findings.map((finding) => <FindingLine key={finding.findingId} finding={finding} />)}
                    {signal.releases.map((release) => <ReleaseLine key={release.releaseId} release={release} showProduct />)}
                  </ul>
                )}
              </TableCell>
              <TableCell><Assessment signal={signal} onOpen={setStarting} /></TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
      <Pager page={page} pageSize={PAGE_SIZE} total={query.data.totalCount} onPage={setPage} />
      {starting && <OpenCaseDialog start={starting} onClose={() => setStarting(null)} />}
    </>
  )
}

export function SignalsTab() {
  const [projectId, setProjectId] = useUrlParam('project')
  const [unassessed, setUnassessed] = useState(false)
  return (
    <Card data-tour="compliance.signals">
      <CardHeader>
        <CardTitle className="text-base">Exploited vulnerabilities</CardTitle>
        <CardDescription>
          Vulnerabilities of your projects and releases that the US agency CISA lists as exploited somewhere. That is a reason to check
          whether your own product was attacked. It is not proof, and does not by itself have to be reported to an authority.
        </CardDescription>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={unassessed} onChange={(e) => setUnassessed(e.target.checked)} />
          Only those without a case
        </label>
        {projectId && (
          <p className="text-sm">
            One project only.{' '}
            <button type="button" className="text-primary hover:underline" onClick={() => setProjectId(null)}>Show all projects</button>
          </p>
        )}
      </CardHeader>
      <CardContent>
        <Signals key={`${projectId}:${unassessed}`} projectId={projectId} unassessed={unassessed} />
      </CardContent>
    </Card>
  )
}
