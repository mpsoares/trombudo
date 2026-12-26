import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Plus } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Pager } from '@/features/licenses/package-approval-ui'
import { apiClient } from '@/lib/api-client'
import { formatDateTime, toNumber } from '@/lib/format'
import { Link } from '@/lib/router'
import { DECISION_LABELS, formatMoment, KIND_LABELS, STEP_LABELS } from './cra'
import { OpenCaseDialog } from './OpenCaseDialog'
import { caseLink, ErrorText, Loading, TimeLeft, unwrap } from './compliance-ui'

const PAGE_SIZE = 25

function Cases({ closed }: { closed: boolean }) {
  const [page, setPage] = useState(1)
  const query = useQuery({
    queryKey: ['cra-cases', closed, page],
    refetchInterval: 60_000,
    queryFn: () => unwrap(apiClient.GET('/api/v1/cra-cases', { params: { query: { closed, page, pageSize: PAGE_SIZE } } })),
  })
  if (query.isPending) return <Loading />
  if (query.isError) return <ErrorText error={query.error} />
  if (toNumber(query.data.totalCount) === 0) {
    return (
      <p className="py-10 text-center text-sm text-muted-foreground">
        {closed ? 'No case was closed yet.' : 'No case is open. Open one when an exploited vulnerability or an incident may concern your product.'}
      </p>
    )
  }
  return (
    <>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Case</TableHead>
            <TableHead>Product</TableHead>
            <TableHead>Decision</TableHead>
            <TableHead>{closed ? 'Closed' : 'Next deadline'}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {query.data.items.map((item) => (
            <TableRow key={item.id} className="align-top">
              <TableCell className="[overflow-wrap:anywhere]">
                <Link to={caseLink(item.id)} className="font-medium text-primary hover:underline">Case {toNumber(item.number)}: {item.title}</Link>
                <p className="text-xs text-muted-foreground">{KIND_LABELS[item.kind]}{item.advisoryId && ` · ${item.advisoryId}`}</p>
              </TableCell>
              <TableCell className="text-sm [overflow-wrap:anywhere]">{item.productName}</TableCell>
              <TableCell className="text-sm">{item.decision ? DECISION_LABELS[item.decision] : 'Not decided yet'}</TableCell>
              <TableCell className="text-sm">
                {closed ? formatDateTime(item.closedAt) : item.next ? (
                  <>
                    <TimeLeft deadline={item.next.deadline} />
                    <p className="text-xs text-muted-foreground">{STEP_LABELS[item.next.step]}, {formatMoment(item.next.deadline)}</p>
                  </>
                ) : <span className="text-muted-foreground">None running</span>}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
      <Pager page={page} pageSize={PAGE_SIZE} total={query.data.totalCount} onPage={setPage} />
    </>
  )
}

export function CasesTab() {
  const [closed, setClosed] = useState(false)
  const [opening, setOpening] = useState(false)
  return (
    <Card data-tour="compliance.cases">
      <CardHeader className="flex flex-col gap-3 space-y-0 sm:flex-row sm:items-start sm:justify-between">
        <div className="space-y-1.5">
          <CardTitle className="text-base">Cases</CardTitle>
          <CardDescription>
            One case for each product and exploited vulnerability or severe incident. It holds the decision whether to report it, the
            legal deadlines and what was sent. The portal sends nothing to an authority.
          </CardDescription>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={closed} onChange={(e) => setClosed(e.target.checked)} />
            Show closed cases
          </label>
        </div>
        <Button className="shrink-0" onClick={() => setOpening(true)}><Plus className="h-4 w-4" /> Open a case</Button>
      </CardHeader>
      <CardContent><Cases key={String(closed)} closed={closed} /></CardContent>
      {opening && <OpenCaseDialog onClose={() => setOpening(false)} />}
    </Card>
  )
}
