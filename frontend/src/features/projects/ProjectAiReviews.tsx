import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import {
  AiReviewTriageControls,
  WorkItemBadge,
  triageBadgeVariant,
  triageLabel,
} from '@/features/ai-reviews/AiReviewTriageControls'
import { DiffCodeSnippet } from '@/features/ai-reviews/DiffCodeSnippet'
import { apiClient } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { formatDateTime, toNumber } from '@/lib/format'
import { Link } from '@/lib/router'
import { providerName } from '@/lib/work-items'
import { AppliedGuidance } from './ProjectAiGuidance'
import { coverageLabel, hasReviewResult, resultText, reviewedFiles } from './review-coverage'

type Review = components['schemas']['AiReview']
const active = (review?: Review) => review?.status === 'Queued' || review?.status === 'Running'
const pendingComments = (review?: Review) => review?.prCommentStatus === 'Queued'
const tokens = (review: Review) => (toNumber(review.inputTokens) + toNumber(review.outputTokens)).toLocaleString()
const pr = (review: Review) => review.pullRequestId ? 'PR #' + review.pullRequestId : 'Local review'

function Status({ review }: { review: Review }) {
  return <Badge variant={review.status === 'Failed' ? 'destructive' : active(review) ? 'default' : 'secondary'}>
    {review.status === 'CachedHit' ? 'Cache hit' : review.status}
  </Badge>
}

function CoverageBadge({ review }: { review: Review }) {
  return <Badge variant={review.coverageStatus === 'Partial' ? 'destructive' : 'outline'}>{coverageLabel(review)}</Badge>
}

function CoverageDetails({ review }: { review: Review }) {
  const outsidePortalScope = review.filesSubmitted != null && review.filesIncluded != null
    ? Number(review.filesSubmitted) - Number(review.filesIncluded) : null
  const counts = [
    ['Changed', review.filesChanged], ['Excluded by CLI', review.filesExcluded],
    ['Eligible', review.filesEligible], ['Over budget', review.filesSkippedByBudget],
    ['Submitted', review.filesSubmitted], ['Reviewed', review.filesReviewed],
  ] as const
  const organization = review.orgGuidanceVersion == null ? 'unknown'
    : Number(review.orgGuidanceVersion) === 0 ? 'none' : 'v' + review.orgGuidanceVersion
  return (
    <section className="space-y-3 rounded-md border p-4" aria-label="Review coverage">
      <div className="flex flex-wrap items-center gap-2">
        <h4 className="font-medium">Review coverage</h4>
        <CoverageBadge review={review} />
        {hasReviewResult(review) && <span>{reviewedFiles(review)}</span>}
      </div>
      <dl className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
        {counts.map(([label, count]) => <div key={label}>
          <dt className="text-xs text-muted-foreground">{label}</dt>
          <dd className="font-medium tabular-nums">{count ?? 'Unknown'}</dd>
        </div>)}
      </dl>
      <div className="space-y-1 text-xs text-muted-foreground">
        {review.filesExcluded == null
          ? <p>The CLI did not report exclusion counts for this review.</p>
          : <p>CLI exclusions · {review.filesUnavailable} unavailable or unsafe · {review.filesFiltered} filtered · {review.filesNonProduction} non-production · {review.filesOutOfScope} outside scope</p>}
        <p>Outside portal scope · {outsidePortalScope ?? 'Unknown'}</p>
        <p>Package context · {review.contextEntriesIncluded ?? 'Unknown'} selected · {review.contextEntriesOmitted ?? 'Unknown'} omitted by portal · {review.addedPackagesOmitted ?? 'Unknown'} omitted by CLI limit</p>
        {(review.codeContextEntriesIncluded != null || review.codeContextEntriesOmitted != null) && (
          <p>Code context · {review.codeContextEntriesIncluded ?? 0} snippets ({toNumber(review.codeContextBytes).toLocaleString()} bytes) included · {review.codeContextEntriesOmitted ?? 0} omitted</p>
        )}
        <p>Prompt {review.promptVersion || 'unknown'} · Organization guidance {organization}</p>
      </div>
      <p role="status">{resultText(review)}</p>
    </section>
  )
}

function PrCommentStatus({ review }: { review: Review }) {
  const provider = providerName(review.provider)
  switch (review.prCommentStatus) {
    case 'Delivered':
      return <Badge variant="secondary" title={`PR comments posted to ${provider}.`}>Delivered</Badge>
    case 'Queued':
      return <Badge variant="default" title={`Waiting for delivery to ${provider}.`}>Queued</Badge>
    case 'Skipped':
      return (
        <span className="inline-flex flex-wrap items-center gap-1.5">
          <Badge variant="outline">Skipped</Badge>
          <span className="text-xs font-normal text-muted-foreground">{review.prCommentReason}</span>
        </span>
      )
    case 'Failed':
      return <Badge variant="destructive" title={`Delivery moved to the dead letters. Fix the ${provider} connection and retry from Admin → Operations.`}>Failed</Badge>
    default:
      return <Badge variant="outline" title="PR comment delivery was not requested for this review.">Not requested</Badge>
  }
}

export function ProjectAiReviews({ projectId, reviewId }: { projectId: string; reviewId?: string }) {
  const [page, setPage] = useState(1)
  const list = useQuery({
    queryKey: ['ai-reviews', projectId, page],
    enabled: !reviewId,
    queryFn: async () => {
      const { data } = await apiClient.GET('/api/v1/projects/{id}/ai-reviews', {
        params: { path: { id: projectId }, query: { page, pageSize: 20 } },
      })
      if (!data) throw new Error('Could not load reviews.')
      return data
    },
    refetchInterval: query => query.state.data?.items.some(item => active(item) || pendingComments(item)) ? 5000 : false,
  })
  if (reviewId) return <ReviewDetail projectId={projectId} reviewId={reviewId} />
  const data = list.data
  return (
    <Card data-tour="project.ai-reviews">
      <CardHeader>
        <CardTitle className="text-base">AI Reviews</CardTitle>
        <CardDescription>Open a review to inspect advisory findings. Reviews do not affect build gates.</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4 text-sm">
        {list.isPending && <p role="status">Loading reviews…</p>}
        {list.isError && <p role="alert" className="text-destructive">{list.error.message}</p>}
        {data && (data.items.length === 0 ? <p>No reviews yet. After an Admin opts in, run <code>tromba ai-review</code> from the PR pipeline.</p> :
          <Table>
            <TableHeader><TableRow>{['Review', 'Source branch', 'Commit', 'Status', 'Coverage', 'Findings', 'Tokens', 'PR comments'].map(title =>
              <TableHead key={title}>{title}</TableHead>)}</TableRow></TableHeader>
            <TableBody>{data.items.map(review => (
              <TableRow key={review.id}>
                <TableCell>
                  <Link className="font-medium text-primary hover:underline" to={'/projects/' + projectId + '/ai-reviews/' + review.id}>{pr(review)}</Link>
                  <p className="whitespace-nowrap text-xs text-muted-foreground">{formatDateTime(review.requestedAt)}</p>
                </TableCell>
                <TableCell className="max-w-56 break-all">{review.sourceBranch}</TableCell>
                <TableCell><code title={review.commitSha}>{review.commitSha?.slice(0, 8)}</code></TableCell>
                <TableCell><Status review={review} /></TableCell>
                <TableCell>
                  <CoverageBadge review={review} />
                  {hasReviewResult(review) && review.filesReviewed != null && <p className="mt-1 text-xs text-muted-foreground">{reviewedFiles(review)}</p>}
                </TableCell>
                <TableCell>{hasReviewResult(review) ? review.findingsCount : '—'}</TableCell>
                <TableCell>{tokens(review)}</TableCell>
                <TableCell><PrCommentStatus review={review} /></TableCell>
              </TableRow>
            ))}</TableBody>
          </Table>)}
        {(page > 1 || toNumber(data?.total) > 20) && <div className="flex items-center justify-end gap-3">
          <Button variant="outline" size="sm" disabled={page === 1} onClick={() => setPage(page - 1)}>Previous</Button>
          Page {page}
          <Button variant="outline" size="sm" disabled={page * 20 >= toNumber(data?.total)} onClick={() => setPage(page + 1)}>Next</Button>
        </div>}
      </CardContent>
    </Card>
  )
}

function ReviewDetail({ projectId, reviewId }: { projectId: string; reviewId: string }) {
  const { canTriageAiReviews } = useAuth()
  const detail = useQuery({
    queryKey: ['ai-review-detail', projectId, reviewId, canTriageAiReviews],
    gcTime: 0,
    retry: false,
    queryFn: async ({ signal }) => {
      const { data } = await apiClient.GET('/api/v1/ai-reviews/{reviewId}', {
        params: { path: { reviewId } }, signal, cache: 'no-store',
      })
      if (!data || data.review.projectId?.toLowerCase() !== projectId.toLowerCase()) {
        throw new Error('Review unavailable for this project.')
      }
      return data
    },
    refetchInterval: query =>
      (active(query.state.data?.review)
        || pendingComments(query.state.data?.review)
        || query.state.data?.findings.some(item => item.workItemStatus === 'Queued')) ? 5000 :
      canTriageAiReviews && query.state.data?.findings.some(item => item.hasContent) ? 30_000 : false,
  })
  const review = detail.data?.review
  return (
    <div data-tour="project.ai-detail" className="space-y-4 text-sm">
      <Link to={'/projects/' + projectId + '?tab=ai-reviews'} className="text-primary hover:underline">← All AI reviews</Link>
      {detail.isPending && <p role="status">Loading review…</p>}
      {detail.isError && <p role="alert" className="text-destructive">{detail.error.message}</p>}
      {detail.isSuccess && review && <>
        <Card>
          <CardHeader>
            <CardTitle className="flex flex-wrap items-center gap-3 text-base">
              {pr(review)} <Status review={review} /> <PrCommentStatus review={review} />
            </CardTitle>
            <CardDescription className="break-all">{review.sourceBranch} → {review.targetBranch} · {review.commitSha} · {formatDateTime(review.requestedAt)}</CardDescription>
          </CardHeader>
          <CardContent className="space-y-2">
            <p>{review.model} · {tokens(review)} tokens</p>
            <CoverageDetails review={review} />
            {review.guidanceVersion != null && canTriageAiReviews
              ? <AppliedGuidance key={reviewId} reviewId={reviewId} version={review.guidanceVersion} />
              : <p>{review.guidanceVersion == null ? 'No project guidance' : `Project guidance v${review.guidanceVersion}`}</p>}
            {review.skipOrErrorReason && <p>Reason: <code>{review.skipOrErrorReason}</code></p>}
          </CardContent>
        </Card>
        {detail.data.findings.map(({ finding, hasContent, inLatestReview, workItemStatus }) => (
          <Card key={finding.id} className="break-words">
            <CardHeader>
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <Badge variant={['High', 'Critical'].includes(finding.severity ?? '') ? 'destructive' : 'secondary'}>{finding.severity}</Badge>
                <Badge variant={triageBadgeVariant(finding.triageStatus)}>{triageLabel(finding.triageStatus)}</Badge>
                <span>{finding.category} · {finding.confidence} confidence</span>
                {!inLatestReview && <Badge variant="outline">Not in latest review</Badge>}
                {!canTriageAiReviews && (
                  <WorkItemBadge workItemId={finding.workItemId} workItemUrl={finding.workItemUrl} workItemProvider={finding.workItemProvider} workItemStatus={workItemStatus} />
                )}
              </div>
              <CardTitle className="text-base">{finding.title}</CardTitle>
              <CardDescription className="break-all font-mono">{finding.filePath}:{finding.startLine}–{finding.endLine}</CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              <p>{[finding.cweId, finding.relatedPackage, finding.relatedAdvisoryId].filter(Boolean).join(' · ')}</p>
              {canTriageAiReviews && hasContent && finding.contentExpiresAt && Date.parse(finding.contentExpiresAt) > Date.now() ? <>
                {finding.explanation && <p className="whitespace-pre-wrap">{finding.explanation}</p>}
                {finding.suggestedFix && <p className="whitespace-pre-wrap"><strong>Suggested fix</strong> {finding.suggestedFix}</p>}
                {finding.flaggedSnippet && (
                  <DiffCodeSnippet
                    snippet={finding.flaggedSnippet}
                    filePath={finding.filePath}
                    startLine={finding.startLine}
                    endLine={finding.endLine}
                  />
                )}
                <p className="text-xs text-muted-foreground">Content expires {formatDateTime(finding.contentExpiresAt)}</p>
              </> : <p className="text-xs text-muted-foreground">{hasContent && !canTriageAiReviews ? 'Stored content requires the Dev, AppSec Auditor, Auditor or Admin role.' : 'Only metadata is available.'}</p>}
              {canTriageAiReviews && finding.id && (
                <AiReviewTriageControls
                  findingId={finding.id}
                  projectId={projectId}
                  triageStatus={finding.triageStatus}
                  validationOutcome={finding.validationOutcome}
                  triageNote={finding.triageNote}
                  triagedBy={finding.triagedBy}
                  triagedAt={finding.triagedAt}
                  workItemId={finding.workItemId}
                  workItemUrl={finding.workItemUrl}
                  workItemProvider={finding.workItemProvider}
                  workItemStatus={workItemStatus}
                />
              )}
            </CardContent>
          </Card>
        ))}
      </>}
    </div>
  )
}
