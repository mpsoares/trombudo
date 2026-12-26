import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Lock } from 'lucide-react'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { EmailWarning } from '@/features/integrations/EmailWarning'
import { REACHABILITY_LABELS } from '@/features/findings/Reachability'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { formatDateTime, toNumber } from '@/lib/format'
import { Link, useUrlParam } from '@/lib/router'

const PAGE_SIZE = 25

type ExploitedFinding = components['schemas']['ExploitedFinding']

function FindingLine({ finding }: { finding: ExploitedFinding }) {
  return (
    <li className="space-y-0.5 [overflow-wrap:anywhere]">
      <Link to={`/findings?finding=${finding.findingId}`} className="font-medium text-primary hover:underline">
        {finding.packageName} {finding.packageVersion}
      </Link>
      <p className="text-xs text-muted-foreground">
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

function Signals({ projectId }: { projectId: string | null }) {
  const [page, setPage] = useState(1)
  const query = useQuery({
    queryKey: ['exploitation-signals', projectId, page],
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/exploitation-signals', {
        params: { query: { projectId: projectId ?? undefined, page, pageSize: PAGE_SIZE } },
      })
      if (error || !data) throw new Error(extractErrorMessage(error, 'Failed to load the exploited vulnerabilities'))
      return data
    },
  })

  if (query.isPending) return <p role="status" className="py-10 text-center text-sm text-muted-foreground">Loading…</p>
  if (query.isError) return <p role="alert" className="text-sm text-destructive">{query.error.message}</p>

  const total = toNumber(query.data.totalCount)
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE))
  if (total === 0) {
    return (
      <p className="py-10 text-center text-sm text-muted-foreground">
        No vulnerability of {projectId ? 'this project' : 'your projects'} is known to be exploited, as of the last check.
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
          </TableRow>
        </TableHeader>
        <TableBody>
          {query.data.items.map((signal) => (
            <TableRow key={signal.id} className="align-top">
              <TableCell className="whitespace-nowrap font-mono text-xs font-semibold">{signal.advisoryId}</TableCell>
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
                {signal.findings.length === 0 ? (
                  <span className="text-xs text-muted-foreground">No finding any more</span>
                ) : (
                  <ul className="space-y-2">
                    {signal.findings.map((finding) => <FindingLine key={finding.findingId} finding={finding} />)}
                  </ul>
                )}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
      {pages > 1 && (
        <div className="mt-4 flex items-center justify-between border-t pt-4 text-xs text-muted-foreground">
          <span>Page {page} of {pages} ({total} total)</span>
          <div className="flex gap-2">
            <Button variant="outline" size="sm" disabled={page <= 1} onClick={() => setPage(page - 1)}>Previous</Button>
            <Button variant="outline" size="sm" disabled={page >= pages} onClick={() => setPage(page + 1)}>Next</Button>
          </div>
        </div>
      )}
    </>
  )
}

export function CompliancePage() {
  const auth = useAuth()
  const [projectId, setProjectId] = useUrlParam('project')

  if (!auth.isAuditor) {
    return (
      <Card>
        <CardContent className="flex flex-col items-center justify-center gap-3 py-14 text-center">
          <Lock className="h-10 w-10 text-muted-foreground/60" />
          <p className="text-base font-semibold">Auditor or Admin Role Required</p>
          <p className="max-w-md text-sm text-muted-foreground">Exploited vulnerabilities are assessed by Auditors and Admins.</p>
        </CardContent>
      </Card>
    )
  }

  return (
    <div className="space-y-6">
      <EmailWarning link={
        <>
          <p>No reminders are sent yet. They start when the portal can record cases with deadlines.</p>
          {auth.isAdmin && <Link to="/admin/integrations" className="text-primary hover:underline">Open the e-mail contacts</Link>}
        </>
      } />
      <Card data-tour="compliance.signals">
        <CardHeader>
          <CardTitle className="text-base">Exploited vulnerabilities</CardTitle>
          <CardDescription>
            Vulnerabilities of your projects that the US agency CISA lists as exploited somewhere. That is a reason to check
            whether your own product was attacked. It is not proof, and does not by itself have to be reported to an authority.
          </CardDescription>
          {projectId && (
            <p className="text-sm">
              One project only.{' '}
              <button type="button" className="text-primary hover:underline" onClick={() => setProjectId(null)}>Show all projects</button>
            </p>
          )}
        </CardHeader>
        <CardContent>
          <Signals key={projectId} projectId={projectId} />
        </CardContent>
      </Card>
    </div>
  )
}
