import { useEffect, useState } from 'react'
import { useMutation, useMutationState, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  CheckCircle2,
  ExternalLink,
  Eye,
  Flame,
  Info,
  MessageSquare,
  Search,
  Ticket,
  XCircle,
} from 'lucide-react'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { formatDateShort, formatDateTime, severityBadgeClass, toNumber } from '@/lib/format'
import { nvdNotice } from '@/lib/reference-links'
import { Link } from '@/lib/router'

type SystemAdvisory = components['schemas']['SystemAdvisoryResponse']
type SystemAdvisoryStatus = components['schemas']['SystemAdvisoryStatus']
type SystemAdvisoryVersionMatch = components['schemas']['SystemAdvisoryVersionMatch']
type FindingSeverity = components['schemas']['FindingSeverity']

const PAGE_SIZE = 50
const TICKET_MUTATION = ['watchlist', 'create-work-item'] as const

const SOURCE_LABELS: Record<string, string> = {
  Nvd: 'NVD',
  Euvd: 'EUVD',
  CisaKev: 'CISA KEV',
  EnisaKev: 'ENISA KEV',
}

function statusBadgeClass(status: SystemAdvisoryStatus): string {
  switch (status) {
    case 'New':
      return 'border-blue-200 bg-blue-50 text-blue-800'
    case 'Acknowledged':
      return 'border-amber-200 bg-amber-50 text-amber-800'
    case 'Dismissed':
      return 'border-slate-200 bg-slate-100 text-slate-600'
    case 'TicketCreated':
      return 'border-emerald-200 bg-emerald-50 text-emerald-800'
  }
}

function statusLabel(status: SystemAdvisoryStatus): string {
  return status === 'TicketCreated' ? 'Ticket created' : status
}

function isSafeHttpsUrl(url: string | null | undefined): url is string {
  if (!url) return false
  try {
    return new URL(url).protocol === 'https:'
  } catch {
    return false
  }
}

export function WatchlistPage() {
  const auth = useAuth()
  const queryClient = useQueryClient()

  const [statusFilter, setStatusFilter] = useState<SystemAdvisoryStatus | ''>('')
  const [severityFilter, setSeverityFilter] = useState<FindingSeverity | ''>('')
  const [exploitedFilter, setExploitedFilter] = useState<'all' | 'true' | 'false'>('all')
  const [ruleFilter, setRuleFilter] = useState('')
  const [versionMatchFilter, setVersionMatchFilter] = useState<SystemAdvisoryVersionMatch | ''>('')
  const [searchInput, setSearchInput] = useState('')
  const [submittedSearch, setSubmittedSearch] = useState('')
  const [page, setPage] = useState(1)

  const [notice, setNotice] = useState<string | null>(null)
  const [actionError, setActionError] = useState<string | null>(null)
  const pendingTickets = useMutationState({
    filters: { mutationKey: TICKET_MUTATION, status: 'pending' },
    select: (mutation) => mutation.state.variables,
  })

  // Review modal (Auditor / Admin)
  const [reviewItem, setReviewItem] = useState<SystemAdvisory | null>(null)
  const [reviewStatus, setReviewStatus] = useState<Exclude<SystemAdvisoryStatus, 'TicketCreated'>>('Acknowledged')
  const [reviewNotes, setReviewNotes] = useState('')
  const [reviewError, setReviewError] = useState<string | null>(null)

  const rulesQuery = useQuery({
    queryKey: ['watchlist', 'rules'],
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/watchlist-rules')
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load watchlist rules'))
      }
      return data
    },
  })

  const advisoriesQuery = useQuery({
    queryKey: [
      'watchlist',
      'advisories',
      {
        status: statusFilter,
        severity: severityFilter,
        exploited: exploitedFilter,
        ruleId: ruleFilter,
        versionMatch: versionMatchFilter,
        search: submittedSearch,
        page,
      },
    ],
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/system-advisories', {
        params: {
          query: {
            status: statusFilter || undefined,
            severity: severityFilter || undefined,
            exploited: exploitedFilter === 'all' ? undefined : exploitedFilter === 'true',
            ruleId: ruleFilter || undefined,
            versionMatch: versionMatchFilter || undefined,
            search: submittedSearch || undefined,
            page,
            pageSize: PAGE_SIZE,
          },
        },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load watchlist advisories'))
      }
      return data
    },
  })

  const updateAdvisoryMutation = useMutation({
    mutationFn: async (payload: { id: string; status?: SystemAdvisoryStatus; notes?: string }) => {
      const { data, error } = await apiClient.PATCH('/api/v1/system-advisories/{id}', {
        params: { path: { id: payload.id } },
        body: {
          status: payload.status ?? null,
          notes: payload.notes ?? null,
        },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to update advisory'))
      }
      return data
    },
    onSuccess: (updated) => {
      setReviewItem(null)
      setReviewError(null)
      setActionError(null)
      setNotice(`Updated ${updated.externalId} (${statusLabel(updated.status)}).`)
      return queryClient.invalidateQueries({ queryKey: ['watchlist', 'advisories'] })
    },
    onError: (err: Error) => {
      setReviewError(err.message)
    },
  })

  const createWorkItemMutation = useMutation({
    mutationKey: TICKET_MUTATION,
    mutationFn: async (advisoryId: string) => {
      const { data, error } = await apiClient.POST('/api/v1/system-advisories/{id}/work-item', {
        params: { path: { id: advisoryId } },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to create Azure DevOps work item'))
      }
      return data
    },
    onSuccess: (res) => {
      setActionError(null)
      setNotice(
        res.alreadyExisted
          ? `Work item #${res.workItemId} is already linked to this advisory.`
          : `Created Azure DevOps work item #${res.workItemId}.`,
      )
      return queryClient.invalidateQueries({ queryKey: ['watchlist', 'advisories'] })
    },
    onError: (err: Error) => {
      setActionError(err.message)
    },
  })

  const rules = rulesQuery.data ?? []
  const items = advisoriesQuery.data?.items ?? []
  const totalCount = toNumber(advisoriesQuery.data?.totalCount)
  const totalPages = Math.max(1, Math.ceil(totalCount / PAGE_SIZE))

  const pageMissing = advisoriesQuery.isSuccess && !advisoriesQuery.isFetching && page > totalPages
  useEffect(() => {
    if (pageMissing) setPage(totalPages)
  }, [pageMissing, totalPages])

  const hasFilters = Boolean(
    statusFilter || severityFilter || exploitedFilter !== 'all' || ruleFilter || versionMatchFilter || submittedSearch,
  )
  const anyRuleChecked = rules.some((r) => r.syncStates.some((s) => s.lastSucceededAt !== null))

  function openReview(item: SystemAdvisory, presetStatus?: Exclude<SystemAdvisoryStatus, 'TicketCreated'>) {
    setReviewItem(item)
    setReviewStatus(
      presetStatus ?? (item.status === 'TicketCreated' ? 'Acknowledged' : item.status),
    )
    setReviewNotes(item.notes ?? '')
    setReviewError(null)
  }

  function submitReview(e: React.FormEvent) {
    e.preventDefault()
    if (!reviewItem || updateAdvisoryMutation.isPending) return
    const locked = Boolean(reviewItem.workItemId)
    if (!locked && reviewStatus === 'Dismissed' && !reviewNotes.trim()) {
      setReviewError('Notes are required when dismissing an advisory.')
      return
    }
    updateAdvisoryMutation.mutate({
      id: reviewItem.id,
      status: locked ? undefined : reviewStatus,
      notes: reviewNotes,
    })
  }

  return (
    <div className="space-y-6">
      <div className="flex items-start gap-2.5 rounded-lg border border-blue-200 bg-blue-50/70 px-4 py-3 text-xs text-blue-950">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-blue-700" />
        <p>
          Watchlist advisories are matched against NVD, ENISA EUVD and KEV. Rules with a version scope automatically
          exclude advisories whose affected ranges are outside that scope while keeping advisories with unconfirmed
          version data. Watchlist matches never change project findings, SLA metrics, or health scores.
        </p>
      </div>

      {/* Filters */}
      <Card data-tour="watchlist.filters">
        <CardHeader className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <CardTitle className="flex items-center gap-2 text-base">
              <Eye className="h-4 w-4 text-primary" />
              Product Watchlist
            </CardTitle>
            <CardDescription>
              New serious and known-exploited vulnerabilities for infrastructure and system products outside package scans.
            </CardDescription>
          </div>
          {auth.isAdmin && (
            <Link
              to="/admin/feeds"
              className="inline-flex h-8 items-center rounded-md border bg-background px-3 text-xs font-medium hover:bg-accent hover:text-accent-foreground"
            >
              Manage watchlist rules
            </Link>
          )}
        </CardHeader>
        <CardContent className="space-y-3">
          {rulesQuery.isError && (
            <div role="alert" className="flex items-center gap-2 text-sm text-destructive">
              {rulesQuery.error.message}
              <Button size="sm" variant="outline" disabled={rulesQuery.isFetching} onClick={() => void rulesQuery.refetch()}>
                Retry rules
              </Button>
            </div>
          )}
          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-7">
            <Select
              aria-label="Filter by status"
              value={statusFilter}
              onChange={(e) => {
                setStatusFilter(e.target.value as SystemAdvisoryStatus | '')
                setPage(1)
              }}
            >
              <option value="">All statuses</option>
              <option value="New">New</option>
              <option value="Acknowledged">Acknowledged</option>
              <option value="Dismissed">Dismissed</option>
              <option value="TicketCreated">Ticket created</option>
            </Select>

            <Select
              aria-label="Filter by severity"
              value={severityFilter}
              onChange={(e) => {
                setSeverityFilter(e.target.value as FindingSeverity | '')
                setPage(1)
              }}
            >
              <option value="">All severities</option>
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
              <option value="Unknown">Unknown</option>
            </Select>

            <Select
              aria-label="Filter by exploited status"
              value={exploitedFilter}
              onChange={(e) => {
                setExploitedFilter(e.target.value as 'all' | 'true' | 'false')
                setPage(1)
              }}
            >
              <option value="all">Exploited: All</option>
              <option value="true">Exploited only</option>
              <option value="false">Not exploited</option>
            </Select>

            <Select
              aria-label="Filter by watchlist rule"
              disabled={!rulesQuery.data}
              value={ruleFilter}
              onChange={(e) => {
                setRuleFilter(e.target.value)
                setPage(1)
              }}
            >
              <option value="">All rules</option>
              {rules.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.keyword} ({toNumber(r.advisoryCount)})
                </option>
              ))}
            </Select>

            <Select
              aria-label="Filter by version match"
              value={versionMatchFilter}
              onChange={(e) => {
                setVersionMatchFilter(e.target.value as SystemAdvisoryVersionMatch | '')
                setPage(1)
              }}
            >
              <option value="">All version matches</option>
              <option value="Confirmed">In scope (confirmed)</option>
              <option value="Unconfirmed">Version unconfirmed</option>
              <option value="NotScoped">Not version-scoped</option>
            </Select>

            <form
              className="flex gap-1.5 sm:col-span-2"
              onSubmit={(e) => {
                e.preventDefault()
                setSubmittedSearch(searchInput.trim())
                setPage(1)
              }}
            >
              <Input
                value={searchInput}
                onChange={(e) => setSearchInput(e.target.value)}
                placeholder="Search CVE, EUVD, product, summary…"
                aria-label="Search watchlist advisories"
              />
              <Button type="submit" size="sm" variant="secondary">
                <Search className="h-4 w-4" />
              </Button>
            </form>
          </div>

          {hasFilters && (
            <div className="flex items-center justify-between text-xs text-muted-foreground">
              <span>{totalCount} matching {totalCount === 1 ? 'advisory' : 'advisories'}</span>
              <button
                type="button"
                className="text-primary underline underline-offset-2"
                onClick={() => {
                  setStatusFilter('')
                  setSeverityFilter('')
                  setExploitedFilter('all')
                  setRuleFilter('')
                  setVersionMatchFilter('')
                  setSearchInput('')
                  setSubmittedSearch('')
                  setPage(1)
                }}
              >
                Clear filters
              </button>
            </div>
          )}
        </CardContent>
      </Card>

      {notice && (
        <div role="status" className="rounded-md border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-800">
          {notice}
        </div>
      )}
      {actionError && (
        <div role="alert" className="rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive">
          {actionError}
        </div>
      )}

      {/* Advisories Table */}
      <Card data-tour="watchlist.list">
        <CardContent className="p-0">
          {advisoriesQuery.isError ? (
            <div role="alert" className="p-6 text-sm text-destructive">
              {advisoriesQuery.error instanceof Error ? advisoriesQuery.error.message : 'Failed to load advisories'}
            </div>
          ) : advisoriesQuery.isPending || pageMissing || (items.length === 0 && rulesQuery.isPending) ? (
            <p role="status" className="p-6 text-sm text-muted-foreground">
              Loading watchlist advisories…
            </p>
          ) : items.length === 0 ? (
            <div className="space-y-2 p-8 text-center text-sm text-muted-foreground">
              {rulesQuery.isError || hasFilters ? (
                <p>{hasFilters ? 'No advisories match the current filters.' : 'No advisories to display.'}</p>
              ) : rules.length === 0 ? (
                <>
                  <p className="font-medium text-foreground">No watchlist rules configured yet.</p>
                  {auth.isAdmin ? (
                    <p>
                      Add product keywords in{' '}
                      <Link to="/admin/feeds" className="text-primary underline underline-offset-2">
                        Admin Console → Data Sources &amp; Feeds
                      </Link>
                      .
                    </p>
                  ) : (
                    <p>Ask an Admin to add watchlist rules in Admin Console → Data Sources &amp; Feeds.</p>
                  )}
                </>
              ) : !anyRuleChecked ? (
                <>
                  <p className="font-medium text-foreground">Watchlist rules have not been checked yet.</p>
                  <p>
                    Matches will appear after the next WatchlistSync run.
                    {auth.isAdmin && (
                      <>
                        {' '}
                        You can start it now from{' '}
                        <Link to="/admin/feeds" className="text-primary underline underline-offset-2">
                          Data Sources &amp; Feeds
                        </Link>
                        .
                      </>
                    )}
                  </p>
                </>
              ) : (
                <>
                  <p className="font-medium text-foreground">
                    No matching advisories found.
                  </p>
                  <p>
                    None of the configured product keywords matched recent serious or exploited advisories.
                  </p>
                </>
              )}
            </div>
          ) : (
            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Advisory</TableHead>
                    <TableHead>Severity</TableHead>
                    <TableHead>Keyword</TableHead>
                    <TableHead>Sources</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>Work item</TableHead>
                    <TableHead className="text-right">Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {items.map((item) => {
                    const safeLinks = item.links.filter((l) => isSafeHttpsUrl(l.url))
                    const score = item.cvssScore !== null && item.cvssScore !== undefined ? toNumber(item.cvssScore) : null
                    const isCreatingTicket = pendingTickets.includes(item.id)

                    return (
                      <TableRow key={item.id}>
                        <TableCell className="max-w-md space-y-1 align-top">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-mono text-xs font-semibold">{item.externalId}</span>
                            {item.isKev && (
                              <Badge variant="destructive" className="gap-1 text-[10px]">
                                <Flame className="h-3 w-3" />
                                Exploited
                              </Badge>
                            )}
                            {item.versionMatch === 'Confirmed' && (
                              <Badge variant="outline" className="border-emerald-200 bg-emerald-50 text-[10px] text-emerald-800">
                                In scope
                              </Badge>
                            )}
                            {item.versionMatch === 'Unconfirmed' && (
                              <Badge variant="outline" className="border-amber-200 bg-amber-50 text-[10px] text-amber-800">
                                Version unconfirmed
                              </Badge>
                            )}
                            {safeLinks.map((link) => (
                              <a
                                key={link.url}
                                href={link.url}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="inline-flex items-center gap-0.5 rounded border px-1.5 py-0.5 text-[10px] font-medium text-primary hover:bg-accent"
                              >
                                {link.source}
                                <ExternalLink className="h-2.5 w-2.5" />
                              </a>
                            ))}
                          </div>
                          <p className="text-xs font-medium">{item.title}</p>
                          {(item.vendor || item.product) && (
                            <p className="text-[11px] text-muted-foreground">
                              {[item.vendor, item.product].filter(Boolean).join(' · ')}
                            </p>
                          )}
                          {item.affectedVersions && (
                            <p className="font-mono text-[11px] text-muted-foreground">
                              Affected versions: {item.affectedVersions}
                            </p>
                          )}
                          {item.summary && item.summary !== item.title && (
                            <p className="line-clamp-2 text-[11px] text-muted-foreground">{item.summary}</p>
                          )}
                          {item.aliases.length > 0 && (
                            <p className="font-mono text-[10px] text-muted-foreground">
                              Aliases: {item.aliases.join(', ')}
                            </p>
                          )}
                          {item.notes && (
                            <p className="rounded bg-muted/50 px-2 py-1 text-[11px] text-foreground">
                              Note: {item.notes}
                            </p>
                          )}
                          <p className="text-[10px] text-muted-foreground">
                            First seen {formatDateShort(item.firstSeenAt)}
                            {item.publishedAt ? ` · Published ${formatDateShort(item.publishedAt)}` : ''}
                            {item.exploitedSince ? ` · Exploited since ${formatDateShort(item.exploitedSince)}` : ''}
                          </p>
                        </TableCell>

                        <TableCell className="align-top">
                          <div className="flex flex-col items-start gap-1">
                            <Badge variant="outline" className={severityBadgeClass(item.severity)}>
                              {item.severity}
                            </Badge>
                            {score !== null && score > 0 && (
                              <span className="font-mono text-[11px] text-muted-foreground">
                                CVSS {score.toFixed(1)}
                              </span>
                            )}
                          </div>
                        </TableCell>

                        <TableCell className="align-top">
                          <Badge variant="secondary" className="font-mono text-[11px]">
                            {item.matchedKeyword}
                          </Badge>
                        </TableCell>

                        <TableCell className="align-top">
                          <div className="flex flex-wrap gap-1">
                            {item.sources.map((src) => (
                              <Badge key={src} variant="outline" className="text-[10px]">
                                {SOURCE_LABELS[src] ?? src}
                              </Badge>
                            ))}
                          </div>
                        </TableCell>

                        <TableCell className="align-top">
                          <Badge variant="outline" className={statusBadgeClass(item.status)}>
                            {statusLabel(item.status)}
                          </Badge>
                        </TableCell>

                        <TableCell className="align-top text-xs">
                          {item.workItemId ? (
                            isSafeHttpsUrl(item.workItemUrl) ? (
                              <a
                                href={item.workItemUrl}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="inline-flex items-center gap-1 font-mono text-primary underline underline-offset-2"
                              >
                                #{item.workItemId}
                                <ExternalLink className="h-3 w-3" />
                              </a>
                            ) : (
                              <span className="font-mono">#{item.workItemId}</span>
                            )
                          ) : (
                            <Button
                              size="sm"
                              variant="outline"
                              disabled={isCreatingTicket}
                              onClick={() => createWorkItemMutation.mutate(item.id)}
                            >
                              <Ticket className="h-3.5 w-3.5" />
                              {isCreatingTicket ? 'Creating…' : 'Create'}
                            </Button>
                          )}
                        </TableCell>

                        <TableCell className="align-top text-right">
                          {auth.canDecideAppSec ? (
                            <div className="flex flex-wrap justify-end gap-1">
                              {!item.workItemId && item.status !== 'Acknowledged' && (
                                <Button
                                  size="sm"
                                  variant="outline"
                                  onClick={() => openReview(item, 'Acknowledged')}
                                >
                                  <CheckCircle2 className="h-3.5 w-3.5" />
                                  Acknowledge
                                </Button>
                              )}
                              {!item.workItemId && item.status !== 'Dismissed' && (
                                <Button
                                  size="sm"
                                  variant="outline"
                                  onClick={() => openReview(item, 'Dismissed')}
                                >
                                  <XCircle className="h-3.5 w-3.5" />
                                  Dismiss
                                </Button>
                              )}
                              <Button size="sm" variant="ghost" onClick={() => openReview(item)}>
                                <MessageSquare className="h-3.5 w-3.5" />
                                Notes
                              </Button>
                            </div>
                          ) : (
                            <span className="text-xs text-muted-foreground">—</span>
                          )}
                        </TableCell>
                      </TableRow>
                    )
                  })}
                </TableBody>
              </Table>
            </div>
          )}

          {totalPages > 1 && !pageMissing && (
            <div className="flex items-center justify-between border-t px-4 py-3 text-xs text-muted-foreground">
              <span>
                Page {page} of {totalPages} ({totalCount} total)
              </span>
              <div className="flex gap-2">
                <Button size="sm" variant="outline" disabled={page <= 1} onClick={() => setPage((p) => p - 1)}>
                  Previous
                </Button>
                <Button size="sm" variant="outline" disabled={page >= totalPages} onClick={() => setPage((p) => p + 1)}>
                  Next
                </Button>
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      {/* Required source attribution (§7) */}
      <p className="text-xs text-muted-foreground">
        Contains data from ENISA (EUVD). {nvdNotice}
      </p>

      {/* Review / Notes Dialog (Auditor & Admin) */}
      <Dialog
        open={reviewItem !== null}
        onClose={() => { if (!updateAdvisoryMutation.isPending) setReviewItem(null) }}
        title={reviewItem ? `Review ${reviewItem.externalId}` : 'Review advisory'}
        description={
          reviewItem
            ? `${reviewItem.matchedKeyword} · Last updated ${formatDateTime(reviewItem.updatedAt)}`
            : undefined
        }
      >
        {reviewItem && (
          <form className="space-y-4" onSubmit={submitReview}>
            <div className="space-y-1 text-xs">
              <p className="font-medium">{reviewItem.title}</p>
              {reviewItem.affectedVersions && (
                <p className="font-mono text-[11px] text-muted-foreground">
                  Affected versions: {reviewItem.affectedVersions}
                </p>
              )}
              {reviewItem.summary && <p className="text-muted-foreground">{reviewItem.summary}</p>}
            </div>

            {reviewItem.workItemId ? (
              <p className="rounded-md border bg-muted/40 px-3 py-2 text-xs text-muted-foreground">
                Status is locked to <strong>Ticket created</strong> because work item #{reviewItem.workItemId} exists.
                You can still update notes below.
              </p>
            ) : (
              <div className="space-y-1">
                <label htmlFor="watchlist-review-status" className="block text-xs font-medium">
                  Status
                </label>
                <Select
                  id="watchlist-review-status"
                  disabled={updateAdvisoryMutation.isPending}
                  value={reviewStatus}
                  onChange={(e) => setReviewStatus(e.target.value as Exclude<SystemAdvisoryStatus, 'TicketCreated'>)}
                >
                  <option value="New">New</option>
                  <option value="Acknowledged">Acknowledged</option>
                  <option value="Dismissed">Dismissed</option>
                </Select>
              </div>
            )}

            <div className="space-y-1">
              <label htmlFor="watchlist-review-notes" className="block text-xs font-medium">
                Notes {!reviewItem.workItemId && reviewStatus === 'Dismissed' ? '(required to dismiss)' : '(optional)'}
              </label>
              <textarea
                id="watchlist-review-notes"
                disabled={updateAdvisoryMutation.isPending}
                rows={4}
                maxLength={4000}
                value={reviewNotes}
                onChange={(e) => setReviewNotes(e.target.value)}
                placeholder="Explain whether the installed version is affected, mitigating controls, or next steps…"
                className="w-full rounded-md border bg-background px-3 py-2 text-xs focus:outline-none focus:ring-2 focus:ring-ring"
              />
            </div>

            {reviewError && (
              <p role="alert" className="text-xs text-destructive">
                {reviewError}
              </p>
            )}

            <div className="flex justify-end gap-2">
              <Button type="button" variant="outline" disabled={updateAdvisoryMutation.isPending} onClick={() => setReviewItem(null)}>
                Cancel
              </Button>
              <Button type="submit" disabled={updateAdvisoryMutation.isPending}>
                {updateAdvisoryMutation.isPending ? 'Saving…' : 'Save'}
              </Button>
            </div>
          </form>
        )}
      </Dialog>
    </div>
  )
}
