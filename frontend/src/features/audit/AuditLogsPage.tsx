import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Lock, Search } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { formatDateTime, toNumber } from '@/lib/format'

const PAGE_SIZE = 25

function formatDetailsJson(raw: string): string {
  try {
    return JSON.stringify(JSON.parse(raw), null, 2)
  } catch {
    return raw
  }
}

export function AuditLogsPage() {
  const auth = useAuth()

  const [actor, setActor] = useState('')
  const [entityType, setEntityType] = useState('')
  const [action, setAction] = useState('')
  const [fromDate, setFromDate] = useState('')
  const [toDate, setToDate] = useState('')
  const [applied, setApplied] = useState({
    actor: '',
    entityType: '',
    action: '',
    from: '',
    to: '',
  })
  const [page, setPage] = useState(1)
  const [expandedId, setExpandedId] = useState<string | null>(null)

  const auditQuery = useQuery({
    queryKey: ['audit-logs', applied, page, PAGE_SIZE],
    enabled: auth.isAnyAuditor,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/audit-logs', {
        params: {
          query: {
            actor: applied.actor || undefined,
            entityType: applied.entityType || undefined,
            action: applied.action || undefined,
            from: applied.from ? new Date(applied.from).toISOString() : undefined,
            to: applied.to ? new Date(applied.to).toISOString() : undefined,
            page,
            pageSize: PAGE_SIZE,
          },
        },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load audit logs'))
      }
      return data
    },
  })

  if (!auth.isAnyAuditor) {
    return (
      <Card>
        <CardContent className="flex flex-col items-center justify-center gap-3 py-14 text-center">
          <Lock className="h-10 w-10 text-muted-foreground/60" />
          <p className="text-base font-semibold">Auditor or Admin Role Required</p>
          <p className="max-w-md text-sm text-muted-foreground">
            Audit logs are restricted to Auditors, License Auditors, AppSec Auditors and Admins.
            {auth.devAuthEnabled
              ? ' Use the Dev Role switcher in the top bar to preview this view.'
              : ''}
          </p>
        </CardContent>
      </Card>
    )
  }

  const items = auditQuery.data?.items ?? []
  const totalCount = toNumber(auditQuery.data?.totalCount)
  const totalPages = Math.max(1, Math.ceil(totalCount / PAGE_SIZE))

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader data-tour="audit.filters" className="space-y-4">
          <div className="flex flex-col gap-1 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <CardTitle>Audit Logs</CardTitle>
              <CardDescription>
                Append-only history of all governance mutations across license policies and
                suppressions.
              </CardDescription>
            </div>
            <Badge variant="secondary">{totalCount} entries</Badge>
          </div>

          <form
            className="grid gap-2 sm:grid-cols-2 lg:grid-cols-6"
            onSubmit={(e) => {
              e.preventDefault()
              setApplied({
                actor: actor.trim(),
                entityType,
                action: action.trim(),
                from: fromDate,
                to: toDate,
              })
              setPage(1)
            }}
          >
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
              <Input
                value={actor}
                onChange={(e) => setActor(e.target.value)}
                placeholder="Actor email…"
                className="pl-8"
              />
            </div>

            <Select
              aria-label="Filter by entity type"
              value={entityType}
              onChange={(e) => setEntityType(e.target.value)}
            >
              <option value="">All entities</option>
              <option value="LicensePolicy">LicensePolicy</option>
              <option value="Suppression">Suppression</option>
            </Select>

            <Input
              value={action}
              onChange={(e) => setAction(e.target.value)}
              placeholder="Action (e.g., Created)"
            />

            <Input
              type="datetime-local"
              aria-label="From date"
              value={fromDate}
              onChange={(e) => setFromDate(e.target.value)}
            />

            <Input
              type="datetime-local"
              aria-label="To date"
              value={toDate}
              onChange={(e) => setToDate(e.target.value)}
            />

            <div className="flex gap-2">
              <Button type="submit" variant="secondary" className="flex-1">
                Apply
              </Button>
              <Button
                type="button"
                variant="ghost"
                onClick={() => {
                  setActor('')
                  setEntityType('')
                  setAction('')
                  setFromDate('')
                  setToDate('')
                  setApplied({ actor: '', entityType: '', action: '', from: '', to: '' })
                  setPage(1)
                }}
              >
                Reset
              </Button>
            </div>
          </form>
        </CardHeader>

        <CardContent data-tour="audit.table">
          {auditQuery.isPending ? (
            <p className="py-10 text-center text-sm text-muted-foreground">Loading audit logs…</p>
          ) : auditQuery.isError ? (
            <div className="rounded-md border border-destructive/30 bg-destructive/5 p-4 text-sm text-destructive">
              {auditQuery.error instanceof Error
                ? auditQuery.error.message
                : 'Failed to load audit logs'}
            </div>
          ) : items.length === 0 ? (
            <p className="py-10 text-center text-sm text-muted-foreground">
              No audit log entries match the selected filters.
            </p>
          ) : (
            <>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Timestamp</TableHead>
                    <TableHead>Actor</TableHead>
                    <TableHead>Action</TableHead>
                    <TableHead>Entity</TableHead>
                    <TableHead className="text-right">Details</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {items.map((log) => {
                    const isExpanded = expandedId === log.id
                    return (
                      <TableRow key={log.id}>
                        <TableCell className="whitespace-nowrap text-xs text-muted-foreground">
                          {formatDateTime(log.timestamp)}
                        </TableCell>
                        <TableCell className="text-xs font-medium">{log.actor}</TableCell>
                        <TableCell>
                          <Badge variant="outline" className="font-mono">
                            {log.action}
                          </Badge>
                        </TableCell>
                        <TableCell className="text-xs">
                          <span className="font-semibold">{log.entityType}</span>{' '}
                          <span className="font-mono text-muted-foreground">
                            {log.entityId.slice(0, 8)}
                          </span>
                        </TableCell>
                        <TableCell className="text-right">
                          <Button
                            variant="ghost"
                            size="sm"
                            onClick={() => setExpandedId(isExpanded ? null : log.id)}
                          >
                            {isExpanded ? 'Hide JSON' : 'View JSON'}
                          </Button>
                          {isExpanded && (
                            <pre className="mt-2 max-h-60 overflow-auto rounded-md border bg-muted/50 p-3 text-left font-mono text-[11px]">
                              {formatDetailsJson(log.detailsJson)}
                            </pre>
                          )}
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
