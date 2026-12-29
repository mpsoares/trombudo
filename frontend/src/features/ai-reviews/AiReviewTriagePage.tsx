import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { ShieldCheck } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Select } from '@/components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import {
  AiReviewTriageControls,
  TRIAGE_STATUSES,
  triageBadgeVariant,
  triageLabel,
} from '@/features/ai-reviews/AiReviewTriageControls'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { formatDateTime, toNumber } from '@/lib/format'
import { Link } from '@/lib/router'
import { AiReviewBenchmarksTab } from './AiReviewBenchmarksTab'
import { suggestionKey } from './triage-feedback'

const PAGE_SIZE = 25

function formatPrecision(rate: number | string | null | undefined): string {
  if (rate === null || rate === undefined) return '—'
  return `${Math.round(toNumber(rate) * 100)}%`
}

export function AiReviewTriagePage() {
  const auth = useAuth()
  const [activeTab, setActiveTab] = useState<'queue' | 'benchmarks'>('queue')
  const [windowDays, setWindowDays] = useState<30 | 90>(30)
  const [projectId, setProjectId] = useState('')
  const [status, setStatus] = useState('')
  const [severity, setSeverity] = useState('')
  const [category, setCategory] = useState('')
  const [confidence, setConfidence] = useState('')
  const [page, setPage] = useState(1)

  const projectsQuery = useQuery({
    queryKey: ['projects', 'selector'],
    enabled: auth.canTriageAiReviews,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/projects', {
        params: { query: { page: 1, pageSize: 200 } },
      })
      if (error || !data) throw new Error(extractErrorMessage(error, 'Failed to load projects.'))
      return data.items
    },
  })

  const queueQuery = useQuery({
    queryKey: ['ai-review-findings', auth.canTriageAiReviews, projectId, status, severity, category, confidence, windowDays, page],
    enabled: auth.canTriageAiReviews,
    gcTime: 0,
    queryFn: async ({ signal }) => {
      const { data, error } = await apiClient.GET('/api/v1/ai-reviews/findings', {
        params: {
          query: {
            projectId: projectId || undefined,
            status: status || undefined,
            severity: severity || undefined,
            category: category || undefined,
            confidence: confidence || undefined,
            days: windowDays,
            page,
            pageSize: PAGE_SIZE,
          },
        },
        signal,
        cache: 'no-store',
      })
      if (error || !data) throw new Error(extractErrorMessage(error, 'Could not load AI review triage queue.'))
      return data
    },
    refetchInterval: (query) => {
      const items = query.state.data?.items
      if (items?.some((item) => item.workItemStatus === 'Queued')) return 5000
      return items?.some((item) => item.hasContent) ? 30_000 : false
    },
  })

  if (!auth.canTriageAiReviews) {
    return (
      <Card>
        <CardHeader>
          <CardTitle className="text-base">AI Review Triage</CardTitle>
          <CardDescription>
            AI review triage and precision metrics require the Dev, AppSec Auditor, Auditor or Admin role.
          </CardDescription>
        </CardHeader>
      </Card>
    )
  }

  const data = queueQuery.data
  const precision = data?.precision
  const total = toNumber(data?.total)
  const hasFilters = Boolean(projectId || status || severity || category || confidence)

  function resetFilters() {
    setProjectId('')
    setStatus('')
    setSeverity('')
    setCategory('')
    setConfidence('')
    setPage(1)
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="flex items-center gap-2 text-lg font-semibold">
            <ShieldCheck className="h-5 w-5 text-primary" />
            AI Review Triage
          </h2>
          <p className="text-sm text-muted-foreground">
            Triage deduplicated advisory findings across pull requests, track model precision, and benchmark models against approved evaluation sets.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <div className="inline-flex rounded-md border bg-muted/40 p-0.5" role="tablist" aria-label="AI Review sections">
            <Button
              type="button"
              role="tab"
              aria-selected={activeTab === 'queue'}
              variant={activeTab === 'queue' ? 'default' : 'ghost'}
              size="sm"
              className="h-7 px-3 text-xs"
              onClick={() => setActiveTab('queue')}
            >
              Triage queue
            </Button>
            <Button
              type="button"
              role="tab"
              aria-selected={activeTab === 'benchmarks'}
              variant={activeTab === 'benchmarks' ? 'default' : 'ghost'}
              size="sm"
              className="h-7 px-3 text-xs"
              onClick={() => setActiveTab('benchmarks')}
            >
              Model benchmarks
            </Button>
          </div>
          {activeTab === 'queue' && (
            <>
              <span className="text-muted-foreground">Precision window:</span>
              <Select
                aria-label="Precision metrics window"
                value={String(windowDays)}
                onChange={(e) => setWindowDays(Number(e.target.value) === 90 ? 90 : 30)}
                className="h-8 w-28 text-xs"
              >
                <option value="30">Last 30 days</option>
                <option value="90">Last 90 days</option>
              </Select>
            </>
          )}
        </div>
      </div>

      {activeTab === 'benchmarks' ? (
        <AiReviewBenchmarksTab />
      ) : (
        <>
      <section data-tour="ai-reviews.precision" className="space-y-4">
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
          <Card>
            <CardHeader className="pb-2">
              <CardDescription>Precision ({windowDays}d)</CardDescription>
              <CardTitle className="text-2xl">{formatPrecision(precision?.precisionRate)}</CardTitle>
            </CardHeader>
            <CardContent className="text-xs text-muted-foreground">
              Confirmed / (Confirmed + False positive). {precision?.unknownCount ?? '—'} unknown excluded.
            </CardContent>
          </Card>
          <Card>
            <CardHeader className="pb-2">
              <CardDescription>Confirmed</CardDescription>
              <CardTitle className="text-2xl">{precision ? toNumber(precision.confirmedCount) : '—'}</CardTitle>
            </CardHeader>
            <CardContent className="text-xs text-muted-foreground">
              Includes confirmed issues later fixed or reopened
            </CardContent>
          </Card>
          <Card>
            <CardHeader className="pb-2">
              <CardDescription>False positives</CardDescription>
              <CardTitle className="text-2xl">{precision ? toNumber(precision.falsePositiveCount) : '—'}</CardTitle>
            </CardHeader>
            <CardContent className="text-xs text-muted-foreground">
              Excluded from PR comment summaries
            </CardContent>
          </Card>
          <Card>
            <CardHeader className="pb-2">
              <CardDescription>Open ({windowDays}d)</CardDescription>
              <CardTitle className="text-2xl">{precision ? toNumber(precision.openCount) : '—'}</CardTitle>
            </CardHeader>
            <CardContent className="text-xs text-muted-foreground">
              {precision ? `${toNumber(precision.totalFindings)} total unique findings` : 'Waiting for data'}
            </CardContent>
          </Card>
          <Card>
            <CardHeader className="pb-2">
              <CardDescription>Reviews run ({windowDays}d)</CardDescription>
              <CardTitle className="text-2xl">{precision ? toNumber(precision.reviewsCount) : '—'}</CardTitle>
            </CardHeader>
            <CardContent className="text-xs text-muted-foreground">
              Completed and cached PR reviews
            </CardContent>
          </Card>
        </div>

        {precision && (precision.byModel.length > 0 || precision.byProject.length > 0) && (
          <div className="grid gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-sm">Precision by model</CardTitle>
                <CardDescription className="text-xs">Attributed to the model of each finding&apos;s first review.</CardDescription>
              </CardHeader>
              <CardContent>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Model</TableHead>
                      <TableHead>Confirmed</TableHead>
                      <TableHead>False positive</TableHead>
                      <TableHead>Precision</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {precision.byModel.map((row) => (
                      <TableRow key={row.model}>
                        <TableCell className="font-mono text-xs">{row.model || 'Unknown'}</TableCell>
                        <TableCell>{row.confirmed}</TableCell>
                        <TableCell>{row.falsePositive}</TableCell>
                        <TableCell>{formatPrecision(row.precisionRate)}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </CardContent>
            </Card>

            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-sm">Precision by project</CardTitle>
                <CardDescription className="text-xs">Each deduplicated finding counts once per PR.</CardDescription>
              </CardHeader>
              <CardContent>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Project</TableHead>
                      <TableHead>Confirmed</TableHead>
                      <TableHead>False positive</TableHead>
                      <TableHead>Precision</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {precision.byProject.map((row) => (
                      <TableRow key={row.projectId}>
                        <TableCell>
                          <Link className="font-medium text-primary hover:underline" to={`/projects/${row.projectId}?tab=ai-reviews`}>
                            {row.projectName}
                          </Link>
                        </TableCell>
                        <TableCell>{row.confirmed}</TableCell>
                        <TableCell>{row.falsePositive}</TableCell>
                        <TableCell>{formatPrecision(row.precisionRate)}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </CardContent>
            </Card>
          </div>
        )}
        {precision && precision.falsePositivePatterns.length > 0 && (
          <Card>
            <CardHeader>
              <CardTitle className="text-sm">Recurring false positives</CardTitle>
              <CardDescription>
                These patterns appeared in at least two pull requests in the same project.
                Review the evidence before proposing guidance. Suggestions require approval and never suppress findings.
              </CardDescription>
            </CardHeader>
            <CardContent className="divide-y">
              {precision.falsePositivePatterns.map(pattern => (
                <div key={[pattern.projectId, pattern.category, pattern.identifier].join(':')}
                  className="flex flex-wrap items-center justify-between gap-2 py-2 text-sm">
                  <div>
                    <p className="font-medium">{pattern.projectName} · {pattern.identifier}</p>
                    <p className="text-xs text-muted-foreground">
                      {pattern.category} · {pattern.findings} findings across {pattern.pullRequests} PRs
                    </p>
                  </div>
                  <Link className="text-primary hover:underline"
                    to={`/projects/${pattern.projectId}?tab=settings&reviewCheck=${suggestionKey(pattern)}`}>
                    Review guidance suggestion
                  </Link>
                </div>
              ))}
            </CardContent>
          </Card>
        )}
      </section>

      <Card data-tour="ai-reviews.filters">
        <CardContent className="pt-4">
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-6">
            <Select
              aria-label="Filter by project"
              value={projectId}
              onChange={(e) => {
                setProjectId(e.target.value)
                setPage(1)
              }}
            >
              <option value="">All projects</option>
              {(projectsQuery.data ?? []).map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name} ({p.slug})
                </option>
              ))}
            </Select>

            <Select
              aria-label="Filter by triage status"
              value={status}
              onChange={(e) => {
                setStatus(e.target.value)
                setPage(1)
              }}
            >
              <option value="">All triage statuses</option>
              {TRIAGE_STATUSES.map((value) => (
                <option key={value} value={value}>
                  {triageLabel(value)}
                </option>
              ))}
            </Select>

            <Select
              aria-label="Filter by severity"
              value={severity}
              onChange={(e) => {
                setSeverity(e.target.value)
                setPage(1)
              }}
            >
              <option value="">All severities</option>
              {['Critical', 'High', 'Medium', 'Low', 'Info'].map((value) => (
                <option key={value} value={value}>
                  {value}
                </option>
              ))}
            </Select>

            <Select
              aria-label="Filter by category"
              value={category}
              onChange={(e) => {
                setCategory(e.target.value)
                setPage(1)
              }}
            >
              <option value="">All categories</option>
              <option value="CodeSecurity">CodeSecurity</option>
              <option value="DependencyRisk">DependencyRisk</option>
            </Select>

            <Select
              aria-label="Filter by confidence"
              value={confidence}
              onChange={(e) => {
                setConfidence(e.target.value)
                setPage(1)
              }}
            >
              <option value="">All confidence levels</option>
              {['High', 'Medium', 'Low'].map((value) => (
                <option key={value} value={value}>
                  {value}
                </option>
              ))}
            </Select>

            <Button type="button" variant="outline" disabled={!hasFilters} onClick={resetFilters}>
              Reset filters
            </Button>
          </div>
        </CardContent>
      </Card>

      <section data-tour="ai-reviews.queue" className="space-y-3">
        {queueQuery.isPending && <p role="status" className="text-sm text-muted-foreground">Loading AI review findings…</p>}
        {queueQuery.isError && (
          <p role="alert" className="rounded-md border border-destructive/30 bg-destructive/5 p-3 text-sm text-destructive">
            {queueQuery.error.message}
          </p>
        )}
        {data && data.items.length === 0 && (
          <Card>
            <CardContent className="py-8 text-center text-sm text-muted-foreground">
              {hasFilters ? 'No AI review findings match the active filters.' : 'No AI review findings recorded yet.'}
            </CardContent>
          </Card>
        )}

        {data?.items.map((item) => (
          <Card key={item.id} className="break-words text-sm">
            <CardHeader className="pb-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <Badge variant={['High', 'Critical'].includes(item.severity) ? 'destructive' : 'secondary'}>
                    {item.severity}
                  </Badge>
                  <Badge variant={triageBadgeVariant(item.triageStatus)}>{triageLabel(item.triageStatus)}</Badge>
                  <span className="text-muted-foreground">
                    {item.category} · {item.confidence} confidence
                  </span>
                  {toNumber(item.sightingsCount) > 1 && (
                    <Badge variant="outline">{item.sightingsCount} pushes</Badge>
                  )}
                  {!item.inLatestReview && <Badge variant="outline">Not in latest review</Badge>}
                </div>
                <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                  <Link className="font-medium text-primary hover:underline" to={`/projects/${item.projectId}?tab=ai-reviews`}>
                    {item.projectName}
                  </Link>
                  <span>·</span>
                  <Link
                    className="font-medium text-primary hover:underline"
                    to={`/projects/${item.projectId}/ai-reviews/${item.lastReviewId}`}
                  >
                    {item.pullRequestId ? `PR #${item.pullRequestId}` : item.sourceBranch || 'Review'}
                  </Link>
                  <span>·</span>
                  <span className="font-mono">{item.model}</span>
                  <span>·</span>
                  <span>{formatDateTime(item.createdAt)}</span>
                </div>
              </div>
              <CardTitle className="text-base">{item.title}</CardTitle>
              <CardDescription className="break-all font-mono text-xs">
                {item.filePath}:{item.startLine}–{item.endLine}
                {[item.cweId, item.relatedPackage, item.relatedAdvisoryId].filter(Boolean).length > 0 && (
                  <> · {[item.cweId, item.relatedPackage, item.relatedAdvisoryId].filter(Boolean).join(' · ')}</>
                )}
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              {item.hasContent && item.contentExpiresAt && Date.parse(item.contentExpiresAt) > Date.now() ? (
                <div className="space-y-2">
                  {item.explanation && <p className="whitespace-pre-wrap">{item.explanation}</p>}
                  {item.suggestedFix && (
                    <p className="whitespace-pre-wrap">
                      <strong>Suggested fix:</strong> {item.suggestedFix}
                    </p>
                  )}
                  {item.flaggedSnippet && (
                    <pre className="overflow-auto rounded-md bg-muted p-3 text-xs">
                      <code>{item.flaggedSnippet}</code>
                    </pre>
                  )}
                  <p className="text-xs text-muted-foreground">
                    Content expires {formatDateTime(item.contentExpiresAt)}
                  </p>
                </div>
              ) : (
                <p className="text-xs text-muted-foreground">Only metadata is available.</p>
              )}

              <AiReviewTriageControls
                findingId={item.id}
                triageStatus={item.triageStatus}
                validationOutcome={item.validationOutcome}
                triageNote={item.triageNote}
                triagedBy={item.triagedBy}
                triagedAt={item.triagedAt}
                workItemId={item.workItemId}
                workItemUrl={item.workItemUrl}
                workItemStatus={item.workItemStatus}
              />
            </CardContent>
          </Card>
        ))}

        {(page > 1 || total > PAGE_SIZE) && (
          <div className="flex items-center justify-end gap-3 text-sm">
            <Button variant="outline" size="sm" disabled={page === 1} onClick={() => setPage(page - 1)}>
              Previous
            </Button>
            <span>
              Page {page} of {Math.max(1, Math.ceil(total / PAGE_SIZE))}
            </span>
            <Button variant="outline" size="sm" disabled={page * PAGE_SIZE >= total} onClick={() => setPage(page + 1)}>
              Next
            </Button>
          </div>
        )}
      </section>
        </>
      )}
    </div>
  )
}
