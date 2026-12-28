import { ReferenceLinks } from '@/components/ReferenceLinks'
import { useEffect, useState } from 'react'
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Check, Clock, Pencil, Plus, Search, Trash2, X } from 'lucide-react'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { useEmailStatus } from '@/features/integrations/EmailWarning'
import { BulkReviewModal } from '@/features/suppressions/BulkReviewModal'
import { ReviewSuppressionModal } from '@/features/suppressions/ReviewSuppressionModal'
import { SuppressionModal } from '@/features/suppressions/SuppressionModal'
import { RuleStatusChips, VexKindChip } from '@/features/suppressions/SuppressionTaxonomy'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { canDecide, isOwnRequest, queueTargetType } from '@/lib/roles'
import { Link } from '@/lib/router'
import { formatDateTime, suppressionStatusBadgeClass, toNumber } from '@/lib/format'
import { Requester } from './Requester'

type SuppressionResponse = components['schemas']['SuppressionResponse']
type SuppressionReviewDecision = components['schemas']['SuppressionReviewDecision']
type SuppressionStatus = components['schemas']['SuppressionStatus']
type SuppressionTargetType = components['schemas']['SuppressionTargetType']

const PAGE_SIZE = 25
const QUEUE_PAGE_SIZE = 50

type RuleState = '' | 'expired' | 'unmatched' | 'gate'

const RULE_STATE_LABELS: Record<Exclude<RuleState, ''>, string> = {
  expired: 'Expired rules',
  unmatched: 'Unmatched rules',
  gate: 'Overrides policy gate',
}

const NEEDS_ANOTHER = 'Another person has to approve this'
const QUEUE_TEXT = {
  Cve: 'Vulnerability requests waiting for your decision.',
  License: 'License requests waiting for your decision.',
  all: 'Requests waiting for your decision.',
}

export function SuppressionsPage() {
  const auth = useAuth()
  const queryClient = useQueryClient()

  const [targetType, setTargetType] = useState<SuppressionTargetType | ''>('')
  const [status, setStatus] = useState<SuppressionStatus | ''>('')
  const [activeOnly, setActiveOnly] = useState(false)
  const [ruleState, setRuleState] = useState<RuleState>('')
  const [searchInput, setSearchInput] = useState('')
  const [submittedSearch, setSubmittedSearch] = useState('')
  const [page, setPage] = useState(1)

  const [modalOpen, setModalOpen] = useState(false)
  const [editing, setEditing] = useState<SuppressionResponse | null>(null)
  const [reviewing, setReviewing] = useState<{
    suppression: SuppressionResponse
    decision: SuppressionReviewDecision
  } | null>(null)
  const [actionError, setActionError] = useState<string | null>(null)
  const [queuePage, setQueuePage] = useState(1)
  const [selectedIds, setSelectedIds] = useState<ReadonlySet<string>>(new Set())
  const [bulkDecision, setBulkDecision] = useState<SuppressionReviewDecision | null>(null)

  // A specialist sees only the requests they can decide on.
  const queueType = queueTargetType(auth)
  const emailStatus = useEmailStatus(auth.canDecideAppSec)
  const pendingQueueQuery = useQuery({
    queryKey: ['suppressions', 'pending-queue', queueType, queuePage],
    placeholderData: keepPreviousData,
    enabled: auth.isAnyAuditor,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/suppressions', {
        params: {
          query: {
            status: 'Pending',
            targetType: queueType,
            page: queuePage,
            pageSize: QUEUE_PAGE_SIZE,
          },
        },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load pending approvals'))
      }
      return data
    },
  })

  const suppressionsQuery = useQuery({
    queryKey: [
      'suppressions',
      { targetType, status, activeOnly, ruleState, search: submittedSearch, page, pageSize: PAGE_SIZE },
    ],
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/suppressions', {
        params: {
          query: {
            targetType: targetType || undefined,
            status: status || undefined,
            activeOnly: activeOnly ? true : undefined,
            expiredOnly: ruleState === 'expired' ? true : undefined,
            unmatchedOnly: ruleState === 'unmatched' ? true : undefined,
            gateOverridesOnly: ruleState === 'gate' ? true : undefined,
            search: submittedSearch || undefined,
            page,
            pageSize: PAGE_SIZE,
          },
        },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load suppressions'))
      }
      return data
    },
  })

  const deleteMutation = useMutation({
    mutationFn: async (id: string) => {
      const { error } = await apiClient.DELETE('/api/v1/suppressions/{id}', {
        params: { path: { id } },
      })
      if (error) {
        throw new Error(extractErrorMessage(error, 'Failed to delete suppression'))
      }
    },
    onSuccess: () => {
      setActionError(null)
      void queryClient.invalidateQueries({ queryKey: ['suppressions'] })
      void queryClient.invalidateQueries({ queryKey: ['audit-logs'] })
    },
    onError: (err) => {
      setActionError(err instanceof Error ? err.message : 'Failed to delete suppression')
    },
  })

  const items = suppressionsQuery.data?.items ?? []
  const totalCount = toNumber(suppressionsQuery.data?.totalCount)
  const totalPages = Math.max(1, Math.ceil(totalCount / PAGE_SIZE))
  const nowMs = Date.now()

  const pendingItems = pendingQueueQuery.data?.items ?? []
  const pendingTotal = toNumber(pendingQueueQuery.data?.totalCount)
  const queuePages = Math.max(1, Math.ceil(pendingTotal / QUEUE_PAGE_SIZE))
  // Only an Admin approves their own request, so nobody else can select theirs.
  const needsAnother = (req: SuppressionResponse) => !auth.isAdmin && isOwnRequest(req, auth.user)
  const selectable = pendingItems.filter((req) => !needsAnother(req))
  // Only requests still waiting on this page count as selected, so one reviewed elsewhere drops out.
  const selected = selectable.filter((req) => selectedIds.has(req.id))
  const allSelected = selectable.length > 0 && selected.length === selectable.length

  const goToQueuePage = (next: number) => {
    setQueuePage(next)
    setSelectedIds(new Set())
  }

  // Reviewing the last requests of the last page leaves it empty: step back to one that still exists.
  const queueLoaded = pendingQueueQuery.isSuccess && !pendingQueueQuery.isPlaceholderData
  useEffect(() => {
    if (queueLoaded && queuePage > queuePages) setQueuePage(queuePages)
  }, [queueLoaded, queuePage, queuePages])

  const toggleSelected = (id: string) =>
    setSelectedIds((current) => {
      const next = new Set(current)
      if (!next.delete(id)) next.add(id)
      return next
    })

  return (
    <div className="space-y-6">
      {auth.isAnyAuditor && (
        <Card data-tour="suppressions.queue" className="border-amber-200/80">
          <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 pb-3">
            <div className="flex items-center gap-2">
              <Clock className="h-4 w-4 text-amber-600" />
              <div>
                <CardTitle className="text-base">Pending Approvals Queue</CardTitle>
                <CardDescription>
                  {QUEUE_TEXT[queueType ?? 'all']}
                </CardDescription>
              </div>
            </div>
            <Badge
              variant="outline"
              className="border-amber-200 bg-amber-50 text-amber-800"
            >
              {pendingQueueQuery.isPending ? '…' : pendingQueueQuery.isError ? 'Unavailable' : `${pendingTotal} pending`}
            </Badge>
          </CardHeader>

          <CardContent>
            {emailStatus.data?.state === 'Ready' && emailStatus.data.allReviewersOptedOut && (
              <p className="mb-3 rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs">
                Everyone who can decide on some of these requests has switched off e-mails, so nobody is told about those by e-mail.{' '}
                {auth.canSignOut && <Link to="/email-settings" className="text-primary hover:underline">Your e-mails</Link>}
              </p>
            )}
            {pendingQueueQuery.isPending ? (
              <p className="py-4 text-center text-xs text-muted-foreground">
                Loading pending requests…
              </p>
            ) : pendingQueueQuery.isError ? (
              <div role="alert" className="rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive">
                {pendingQueueQuery.error instanceof Error
                  ? pendingQueueQuery.error.message
                  : 'Failed to load pending approvals'}
              </div>
            ) : pendingItems.length === 0 ? (
              <p className="py-4 text-center text-xs text-muted-foreground">
                No pending suppression requests in the queue.
              </p>
            ) : (
              <>
              <div className="mb-3 flex min-h-8 flex-wrap items-center gap-2 text-xs">
                <span className="text-muted-foreground" aria-live="polite">
                  {selected.length === 0
                    ? 'Select requests to give them the same decision.'
                    : `${selected.length} selected`}
                </span>
                {selected.length > 0 && (
                  <>
                    <Button size="sm" onClick={() => setBulkDecision('Approve')}>
                      <Check className="h-3.5 w-3.5" />
                      Approve selected
                    </Button>
                    <Button size="sm" variant="outline" onClick={() => setBulkDecision('Reject')}>
                      <X className="h-3.5 w-3.5 text-destructive" />
                      Reject selected
                    </Button>
                    <Button size="sm" variant="ghost" onClick={() => setSelectedIds(new Set())}>
                      Clear
                    </Button>
                  </>
                )}
              </div>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead className="w-8">
                      <input
                        type="checkbox"
                        aria-label="Select all requests on this page"
                        checked={allSelected}
                        disabled={selectable.length === 0}
                        onChange={() =>
                          setSelectedIds(allSelected ? new Set() : new Set(selectable.map((req) => req.id)))
                        }
                        className="h-3.5 w-3.5 accent-primary"
                      />
                    </TableHead>
                    <TableHead>Target</TableHead>
                    <TableHead>Scope</TableHead>
                    <TableHead>Requested By & Reason</TableHead>
                    <TableHead>Requested Expiry</TableHead>
                    <TableHead className="text-right">Decision</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {pendingItems.map((req) => (
                    <TableRow key={req.id}>
                      <TableCell>
                        <input
                          type="checkbox"
                          aria-label={`Select request for ${req.targetValue} in ${req.projectSlug ?? 'all projects'}`}
                          checked={!needsAnother(req) && selectedIds.has(req.id)}
                          disabled={needsAnother(req)}
                          title={needsAnother(req) ? NEEDS_ANOTHER : undefined}
                          onChange={() => toggleSelected(req.id)}
                          className="h-3.5 w-3.5 accent-primary"
                        />
                      </TableCell>
                      <TableCell>
                        <div className="space-y-0.5">
                          <p className="font-mono text-xs font-semibold">{req.targetType === 'Package' ? req.targetValue : <ReferenceLinks id={req.targetValue} license={req.targetType === 'License'} />}</p>
                          <p className="text-xs text-muted-foreground">{req.targetType}</p>
                        </div>
                      </TableCell>
                      <TableCell>
                        {req.projectSlug ? (
                          <Badge variant="outline" className="font-mono">
                            {req.projectSlug}
                          </Badge>
                        ) : (
                          <Badge variant="secondary">Global</Badge>
                        )}
                      </TableCell>
                      <TableCell className="max-w-sm">
                        <div className="space-y-0.5">
                          <p className="text-xs font-medium">
                            <Requester request={req} className="font-medium" />{' '}
                            <span className="text-muted-foreground">• {req.reasonType}</span>{' '}
                            <VexKindChip vexKind={req.vexKind} />{' '}
                            {isOwnRequest(req, auth.user) && <Badge variant="secondary">Your request</Badge>}
                          </p>
                          <p className="line-clamp-2 text-xs text-muted-foreground">
                            {req.justification}
                          </p>
                          <RuleStatusChips suppression={req} className="pt-0.5" />
                        </div>
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground">
                        {formatDateTime(req.expiresAt)}
                      </TableCell>
                      <TableCell className="text-right">
                        <div className="inline-flex items-center gap-1.5">
                          <Button
                            size="sm"
                            variant="default"
                            disabled={needsAnother(req)}
                            title={needsAnother(req) ? NEEDS_ANOTHER : undefined}
                            onClick={() =>
                              setReviewing({ suppression: req, decision: 'Approve' })
                            }
                          >
                            <Check className="h-3.5 w-3.5" />
                            Approve
                          </Button>
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={() =>
                              setReviewing({ suppression: req, decision: 'Reject' })
                            }
                          >
                            <X className="h-3.5 w-3.5 text-destructive" />
                            Reject
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
              {queuePages > 1 && (
                <div className="mt-4 flex items-center justify-between border-t pt-4 text-xs text-muted-foreground">
                  <span>
                    Page {queuePage} of {queuePages} ({pendingTotal} pending)
                  </span>
                  <div className="flex gap-2">
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={queuePage <= 1}
                      onClick={() => goToQueuePage(queuePage - 1)}
                    >
                      Previous
                    </Button>
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={queuePage >= queuePages}
                      onClick={() => goToQueuePage(queuePage + 1)}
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
      )}

      <Card>
        <CardHeader data-tour="suppressions.filters" className="space-y-4">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <CardTitle>Suppressions</CardTitle>
              <CardDescription>
                Time-bounded exceptions for CVEs, packages, or licenses synced by Tromba CLI.
                {!auth.isAnyAuditor && ' (Read-only: request a suppression from a finding.)'}
              </CardDescription>
            </div>
            {auth.isAnyAuditor && (
              <Button
                onClick={() => {
                  setEditing(null)
                  setModalOpen(true)
                }}
              >
                <Plus className="h-4 w-4" />
                {auth.isAdmin ? 'New Suppression' : 'Request suppression'}
              </Button>
            )}
          </div>

          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-6">
            <form
              className="relative flex gap-2 sm:col-span-2"
              onSubmit={(e) => {
                e.preventDefault()
                setSubmittedSearch(searchInput.trim())
                setPage(1)
              }}
            >
              <div className="relative flex-1">
                <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
                <Input
                  value={searchInput}
                  onChange={(e) => setSearchInput(e.target.value)}
                  placeholder="Search target or justification…"
                  className="pl-8"
                />
              </div>
              <Button type="submit" variant="secondary">
                Search
              </Button>
            </form>

            <Select
              aria-label="Filter by target type"
              value={targetType}
              onChange={(e) => {
                setTargetType(e.target.value as SuppressionTargetType | '')
                setPage(1)
              }}
            >
              <option value="">All target types</option>
              <option value="Cve">CVE</option>
              <option value="Package">Package</option>
              <option value="License">License</option>
            </Select>

            <Select
              aria-label="Filter by status"
              value={status}
              onChange={(e) => {
                setStatus(e.target.value as SuppressionStatus | '')
                setPage(1)
              }}
            >
              <option value="">All statuses</option>
              <option value="Approved">Approved</option>
              <option value="Pending">Pending</option>
              <option value="Rejected">Rejected</option>
            </Select>

            <Select
              aria-label="Filter by rule state"
              value={ruleState}
              onChange={(e) => {
                setRuleState(e.target.value as RuleState)
                setPage(1)
              }}
            >
              <option value="">Any rule state</option>
              {(Object.keys(RULE_STATE_LABELS) as Array<Exclude<RuleState, ''>>).map((key) => (
                <option key={key} value={key}>
                  {RULE_STATE_LABELS[key]}
                </option>
              ))}
            </Select>

            <label className="flex h-9 cursor-pointer items-center gap-2 rounded-md border border-input bg-background px-3 text-xs lg:col-span-2">
              <input
                type="checkbox"
                checked={activeOnly}
                onChange={(e) => {
                  setActiveOnly(e.target.checked)
                  setPage(1)
                }}
                className="h-4 w-4 rounded border-input"
              />
              <span className="font-medium">Active (approved & unexpired) only</span>
            </label>
          </div>

          <p className="text-[11px] text-muted-foreground">
            Reasons show the Tromba CLI VEX kind they sync as. <strong>Unmatched</strong> and <strong>Overrides policy gate</strong>{' '}
            are worked out by the portal from its own findings (default-branch scans); they never change findings, SLAs or alerts.
            An unmatched rule has no current finding behind it, but that is not proof it is safe to remove: the portal sees only
            the default-branch scan, and the rule may still be needed on another branch.
          </p>

          {actionError && (
            <div className="rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive">
              {actionError}
            </div>
          )}
        </CardHeader>

        <CardContent data-tour="suppressions.table">
          {suppressionsQuery.isPending ? (
            <p className="py-10 text-center text-sm text-muted-foreground">Loading suppressions…</p>
          ) : suppressionsQuery.isError ? (
            <div className="rounded-md border border-destructive/30 bg-destructive/5 p-4 text-sm text-destructive">
              {suppressionsQuery.error instanceof Error
                ? suppressionsQuery.error.message
                : 'Failed to load suppressions'}
            </div>
          ) : items.length === 0 ? (
            <p className="py-10 text-center text-sm text-muted-foreground">
              No suppressions match the current filters.
            </p>
          ) : (
            <>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Target</TableHead>
                    <TableHead>Scope</TableHead>
                    <TableHead>Reason & Justification</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>Expires At</TableHead>
                    {auth.isAnyAuditor && <TableHead className="text-right">Actions</TableHead>}
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {items.map((sup) => {
                    const isExpired = new Date(sup.expiresAt).getTime() <= nowMs
                    return (
                      <TableRow key={sup.id}>
                        <TableCell>
                          <div className="space-y-0.5">
                            <p className="font-mono text-xs font-semibold">{sup.targetType === 'Package' ? sup.targetValue : <ReferenceLinks id={sup.targetValue} license={sup.targetType === 'License'} />}</p>
                            <p className="text-xs text-muted-foreground">{sup.targetType}</p>
                          </div>
                        </TableCell>
                        <TableCell>
                          {sup.projectSlug ? (
                            <Badge variant="outline" className="font-mono">
                              {sup.projectSlug}
                            </Badge>
                          ) : (
                            <Badge variant="secondary">Global</Badge>
                          )}
                        </TableCell>
                        <TableCell className="max-w-xs">
                          <div className="space-y-0.5">
                            <p className="text-xs font-semibold">
                              {sup.reasonType} <VexKindChip vexKind={sup.vexKind} />
                            </p>
                            <p className="line-clamp-2 text-xs text-muted-foreground">
                              {sup.justification}
                            </p>
                          </div>
                        </TableCell>
                        <TableCell>
                          <Badge
                            variant="outline"
                            className={suppressionStatusBadgeClass(sup.status, isExpired)}
                          >
                            {isExpired && sup.status === 'Approved' ? 'Expired' : sup.status}
                          </Badge>
                          <RuleStatusChips suppression={sup} className="mt-1" />
                        </TableCell>
                        <TableCell className="text-xs text-muted-foreground">
                          <div>{formatDateTime(sup.expiresAt)}</div>
                          {sup.reviewedBy && (
                            <div className="text-[11px]">By {sup.reviewedBy}</div>
                          )}
                        </TableCell>
                        {auth.isAnyAuditor && (
                          <TableCell className="text-right">
                            {canDecide(auth, sup.targetType) && <div className="inline-flex items-center gap-1">
                              <Button
                                variant="ghost"
                                size="icon"
                                aria-label={`Edit suppression ${sup.targetValue}`}
                                onClick={() => {
                                  setEditing(sup)
                                  setModalOpen(true)
                                }}
                              >
                                <Pencil className="h-4 w-4" />
                              </Button>
                              <Button
                                variant="ghost"
                                size="icon"
                                aria-label={`Delete suppression ${sup.targetValue}`}
                                disabled={deleteMutation.isPending}
                                onClick={() => {
                                  if (
                                    window.confirm(
                                      `Delete suppression for "${sup.targetValue}"?`,
                                    )
                                  ) {
                                    deleteMutation.mutate(sup.id)
                                  }
                                }}
                              >
                                <Trash2 className="h-4 w-4 text-destructive" />
                              </Button>
                            </div>}
                          </TableCell>
                        )}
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

      <SuppressionModal open={modalOpen} editing={editing} mode={auth.isAdmin ? 'create' : 'request'} onClose={() => setModalOpen(false)} />

      {bulkDecision && (
        <BulkReviewModal
          requests={selected}
          decision={bulkDecision}
          onClose={() => setBulkDecision(null)}
          onReviewed={() => {
            setBulkDecision(null)
            setSelectedIds(new Set())
          }}
        />
      )}

      <ReviewSuppressionModal
        suppression={reviewing?.suppression ?? null}
        initialDecision={reviewing?.decision ?? 'Approve'}
        onClose={() => setReviewing(null)}
      />
    </div>
  )
}
