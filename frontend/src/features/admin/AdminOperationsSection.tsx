import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { AlertOctagon, Clock, Play, RefreshCw, RotateCcw } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Select } from '@/components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import {
  formatDurationMs,
  formatJobInterval,
  jobStatusBadgeClass,
} from '@/features/admin/job-utils'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { formatDateTime, toNumber } from '@/lib/format'

// Set by the portal when a message was queued for a destination that no longer applies. A retry would only park it again.
const DESTINATION_CHANGED = 'destination_changed'
const DEAD_LETTER_PAGE_SIZE = 20

export function AdminOperationsSection() {
  const auth = useAuth()
  const queryClient = useQueryClient()

  const [jobFilter, setJobFilter] = useState('')
  const [hideEmpty, setHideEmpty] = useState(true)
  const [runsLimit, setRunsLimit] = useState(50)
  const [deadLetterPage, setDeadLetterPage] = useState(1)
  const [jobFeedback, setJobFeedback] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null)
  const [outboxFeedback, setOutboxFeedback] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null)
  const [pendingJobName, setPendingJobName] = useState<string | null>(null)
  const [retryingId, setRetryingId] = useState<string | null>(null)

  const jobsQuery = useQuery({
    queryKey: ['admin', 'jobs'],
    enabled: auth.isAdmin,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/admin/jobs')
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load background jobs'))
      }
      return data
    },
  })

  const runsQuery = useQuery({
    queryKey: ['admin', 'job-runs', jobFilter, runsLimit, hideEmpty],
    enabled: auth.isAdmin,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/admin/jobs/runs', {
        params: {
          query: {
            name: jobFilter || undefined,
            limit: runsLimit,
            hideEmpty,
          },
        },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load job run history'))
      }
      return data
    },
  })

  const deadLettersQuery = useQuery({
    queryKey: ['admin', 'outbox', 'dead-letter', deadLetterPage, DEAD_LETTER_PAGE_SIZE],
    enabled: auth.isAdmin,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/admin/outbox/dead-letter', {
        params: {
          query: {
            page: deadLetterPage,
            pageSize: DEAD_LETTER_PAGE_SIZE,
          },
        },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load outbox dead letters'))
      }
      return data
    },
  })

  const runJobMutation = useMutation({
    mutationFn: async (jobName: string) => {
      setPendingJobName(jobName)
      const { error } = await apiClient.POST('/api/v1/admin/jobs/{jobName}/run', {
        params: { path: { jobName } },
      })
      if (error) {
        throw new Error(extractErrorMessage(error, `Failed to queue ${jobName}`))
      }
      return jobName
    },
    onSuccess: (jobName) => {
      setJobFeedback({ kind: 'ok', text: `Manual run queued for ${jobName}.` })
      void queryClient.invalidateQueries({ queryKey: ['admin', 'jobs'] })
      void queryClient.invalidateQueries({ queryKey: ['admin', 'job-runs'] })
    },
    onError: (err: Error) => {
      setJobFeedback({ kind: 'err', text: err.message })
    },
    onSettled: () => setPendingJobName(null),
  })

  const retryDeadLetterMutation = useMutation({
    mutationFn: async (id: string) => {
      setRetryingId(id)
      const { error } = await apiClient.POST('/api/v1/admin/outbox/{id}/retry', {
        params: { path: { id } },
      })
      if (error) {
        throw new Error(extractErrorMessage(error, 'Failed to retry dead-letter message'))
      }
      return id
    },
    onSuccess: () => {
      setOutboxFeedback({ kind: 'ok', text: 'Dead-letter message requeued for delivery.' })
      void queryClient.invalidateQueries({ queryKey: ['admin', 'outbox', 'dead-letter'] })
      void queryClient.invalidateQueries({ queryKey: ['admin', 'jobs'] })
    },
    onError: (err: Error) => {
      setOutboxFeedback({ kind: 'err', text: err.message })
    },
    onSettled: () => setRetryingId(null),
  })

  const jobs = jobsQuery.data?.jobs ?? []
  const enabledCount = jobs.filter((j) => j.enabled).length
  const pendingOutbox = toNumber(jobsQuery.data?.outbox.pending)
  const deadLetterCount = toNumber(jobsQuery.data?.outbox.deadLetter)

  const deadLetters = deadLettersQuery.data?.items ?? []
  const deadLetterTotal = toNumber(deadLettersQuery.data?.total)
  const deadLetterTotalPages = Math.max(1, Math.ceil(deadLetterTotal / DEAD_LETTER_PAGE_SIZE))

  function refreshAll() {
    void queryClient.invalidateQueries({ queryKey: ['admin', 'jobs'] })
    void queryClient.invalidateQueries({ queryKey: ['admin', 'job-runs'] })
    void queryClient.invalidateQueries({ queryKey: ['admin', 'outbox', 'dead-letter'] })
  }

  return (
    <div className="space-y-6">
      {/* Summary Strip */}
      <div data-tour="admin.counters" className="grid gap-4 sm:grid-cols-3">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardDescription>Scheduled Jobs Enabled</CardDescription>
            <Clock className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <p className="text-2xl font-bold">
              {jobsQuery.isPending ? '—' : `${enabledCount} / ${jobs.length}`}
            </p>
            <p className="mt-1 text-xs text-muted-foreground">Background workers registered in host</p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardDescription>Outbox Pending</CardDescription>
            <RefreshCw className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <p className="text-2xl font-bold">{jobsQuery.isPending ? '—' : pendingOutbox}</p>
            <p className="mt-1 text-xs text-muted-foreground">Messages waiting for delivery</p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardDescription>Outbox Dead Letters</CardDescription>
            <AlertOctagon className={deadLetterCount > 0 ? 'h-4 w-4 text-destructive' : 'h-4 w-4 text-muted-foreground'} />
          </CardHeader>
          <CardContent>
            <p className="text-2xl font-bold">{jobsQuery.isPending ? '—' : deadLetterCount}</p>
            <p className="mt-1 text-xs text-muted-foreground">Exhausted retries requiring inspection</p>
          </CardContent>
        </Card>
      </div>

      {/* Scheduled Jobs Table */}
      <Card data-tour="admin.jobs">
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <CardTitle className="text-base">Background Jobs</CardTitle>
            <CardDescription>
              Schedule status, latest execution, and manual triggers.
            </CardDescription>
          </div>
          <Button type="button" size="sm" variant="outline" onClick={refreshAll}>
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </Button>
        </CardHeader>
        <CardContent className="space-y-3">
          {jobsQuery.isError && (
            <div className="rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive">
              {jobsQuery.error instanceof Error ? jobsQuery.error.message : 'Failed to load jobs'}
            </div>
          )}

          {jobFeedback && (
            <div
              role={jobFeedback.kind === 'err' ? 'alert' : 'status'}
              className={
                jobFeedback.kind === 'ok'
                  ? 'rounded-md border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-800'
                  : 'rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive'
              }
            >
              {jobFeedback.text}
            </div>
          )}

          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Job</TableHead>
                <TableHead>Schedule</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Last Run</TableHead>
                <TableHead>Duration</TableHead>
                <TableHead>Last Error</TableHead>
                <TableHead className="text-right">Action</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {jobsQuery.isPending && (
                <TableRow>
                  <TableCell colSpan={7} className="text-muted-foreground">
                    Loading jobs…
                  </TableCell>
                </TableRow>
              )}
              {jobs.map((job) => {
                const canManualRun = job.canRunManually
                const isSubmitting = runJobMutation.isPending && pendingJobName === job.jobName
                const statusLabel = job.isRunning ? 'Running' : job.lastStatus ?? 'Never'
                return (
                  <TableRow key={job.jobName}>
                    <TableCell className="font-mono text-xs font-medium">{job.jobName}</TableCell>
                    <TableCell className="text-xs">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <Badge variant={job.enabled ? 'outline' : 'secondary'}>
                          {job.enabled ? 'Enabled' : 'Disabled'}
                        </Badge>
                        <span className="text-muted-foreground">{formatJobInterval(job.interval)}</span>
                      </div>
                    </TableCell>
                    <TableCell>
                      <Badge variant="outline" className={jobStatusBadgeClass(statusLabel)}>
                        {statusLabel}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-xs text-muted-foreground">
                      {formatDateTime(job.lastRunAt)}
                    </TableCell>
                    <TableCell className="font-mono text-xs text-muted-foreground">
                      {formatDurationMs(job.lastDurationMs)}
                    </TableCell>
                    <TableCell className="max-w-xs truncate text-xs text-destructive" title={job.lastError ?? undefined}>
                      {job.lastError ?? <span className="text-muted-foreground">—</span>}
                    </TableCell>
                    <TableCell className="text-right">
                      <div className="inline-flex flex-col items-end gap-1">
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={!canManualRun || job.isRunning || isSubmitting}
                          title={
                            canManualRun
                              ? `Queue a manual run of ${job.jobName}`
                              : `${job.jobName} only runs on its schedule`
                          }
                          onClick={() => runJobMutation.mutate(job.jobName)}
                        >
                          <Play className="h-3.5 w-3.5" />
                          {isSubmitting ? 'Queueing…' : 'Run now'}
                        </Button>
                        {!canManualRun && (
                          <span className="text-[11px] text-muted-foreground">
                            Scheduled only
                          </span>
                        )}
                      </div>
                    </TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      {/* Job Run History */}
      <Card data-tour="admin.runs">
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <CardTitle className="text-base">Job Run History</CardTitle>
            <CardDescription>Recent scheduled, post-sync, and manual background executions.</CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <label className="inline-flex cursor-pointer items-center gap-1.5 text-xs">
              <input
                type="checkbox"
                checked={hideEmpty}
                onChange={(e) => setHideEmpty(e.target.checked)}
                className="h-3.5 w-3.5 accent-primary"
              />
              Hide runs with nothing to do
            </label>
            <Select
              aria-label="Filter runs by job"
              value={jobFilter}
              onChange={(e) => setJobFilter(e.target.value)}
              className="h-8 w-44 text-xs"
            >
              <option value="">All jobs</option>
              {jobs.map((j) => (
                <option key={j.jobName} value={j.jobName}>
                  {j.jobName}
                </option>
              ))}
            </Select>
            <Select
              aria-label="Run history limit"
              value={String(runsLimit)}
              onChange={(e) => setRunsLimit(Number(e.target.value))}
              className="h-8 w-28 text-xs"
            >
              <option value="25">Last 25</option>
              <option value="50">Last 50</option>
              <option value="100">Last 100</option>
            </Select>
          </div>
        </CardHeader>
        <CardContent>
          {runsQuery.isError && (
            <div className="mb-3 rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive">
              {runsQuery.error instanceof Error ? runsQuery.error.message : 'Failed to load job runs'}
            </div>
          )}

          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Job</TableHead>
                <TableHead>Trigger</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Started</TableHead>
                <TableHead>Duration</TableHead>
                <TableHead>Items</TableHead>
                <TableHead>Error</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {runsQuery.isPending && (
                <TableRow>
                  <TableCell colSpan={7} className="text-muted-foreground">
                    Loading run history…
                  </TableCell>
                </TableRow>
              )}
              {!runsQuery.isPending && (runsQuery.data ?? []).length === 0 && (
                <TableRow>
                  <TableCell colSpan={7} className="text-muted-foreground">
                    {hideEmpty ? 'No failed runs and no runs that processed anything.' : 'No job runs recorded yet.'}
                  </TableCell>
                </TableRow>
              )}
              {(runsQuery.data ?? []).map((run) => (
                <TableRow key={run.id}>
                  <TableCell className="font-mono text-xs font-medium">{run.jobName}</TableCell>
                  <TableCell>
                    <Badge variant="secondary" className="text-[11px]">
                      {run.trigger}
                    </Badge>
                  </TableCell>
                  <TableCell>
                    <Badge variant="outline" className={jobStatusBadgeClass(run.status)}>
                      {run.status}
                    </Badge>
                  </TableCell>
                  <TableCell className="text-xs text-muted-foreground">
                    {formatDateTime(run.startedAt)}
                  </TableCell>
                  <TableCell className="font-mono text-xs text-muted-foreground">
                    {formatDurationMs(run.durationMs)}
                  </TableCell>
                  <TableCell className="font-mono text-xs">{toNumber(run.itemsProcessed)}</TableCell>
                  <TableCell className="max-w-xs truncate text-xs text-destructive" title={run.errorMessage ?? undefined}>
                    {run.errorMessage ?? <span className="text-muted-foreground">—</span>}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      {/* Outbox Dead Letters */}
      <Card data-tour="admin.dead-letters">
        <CardHeader className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <CardTitle className="text-base">Outbox Dead Letters</CardTitle>
            <CardDescription>
              Failed delivery messages that reached their retry limit. Retrying resets attempts to 0
              and requeues the message for the next dispatcher cycle.
            </CardDescription>
          </div>
          <Badge variant={deadLetterTotal > 0 ? 'destructive' : 'secondary'}>
            {deadLetterTotal} dead-letter {deadLetterTotal === 1 ? 'message' : 'messages'}
          </Badge>
        </CardHeader>
        <CardContent className="space-y-3">
          {deadLettersQuery.isError && (
            <div className="rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive">
              {deadLettersQuery.error instanceof Error
                ? deadLettersQuery.error.message
                : 'Failed to load outbox dead letters'}
            </div>
          )}

          {outboxFeedback && (
            <div
              role={outboxFeedback.kind === 'err' ? 'alert' : 'status'}
              className={
                outboxFeedback.kind === 'ok'
                  ? 'rounded-md border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-800'
                  : 'rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive'
              }
            >
              {outboxFeedback.text}
            </div>
          )}

          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Created</TableHead>
                <TableHead>Event Type</TableHead>
                <TableHead>Destination</TableHead>
                <TableHead>Attempts</TableHead>
                <TableHead>Last Error</TableHead>
                <TableHead>Idempotency Key</TableHead>
                <TableHead className="text-right">Action</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {deadLettersQuery.isPending && (
                <TableRow>
                  <TableCell colSpan={7} className="text-muted-foreground">
                    Loading dead-letter messages…
                  </TableCell>
                </TableRow>
              )}
              {!deadLettersQuery.isPending && deadLetters.length === 0 && (
                <TableRow>
                  <TableCell colSpan={7} className="text-muted-foreground">
                    No dead-letter messages.
                  </TableCell>
                </TableRow>
              )}
              {deadLetters.map((msg) => {
                const isRetrying = retryDeadLetterMutation.isPending && retryingId === msg.id
                return (
                  <TableRow key={msg.id}>
                    <TableCell className="text-xs text-muted-foreground">
                      {formatDateTime(msg.createdAt)}
                    </TableCell>
                    <TableCell className="font-mono text-xs font-medium">{msg.eventType}</TableCell>
                    <TableCell>
                      <Badge variant="outline">{msg.destination}</Badge>
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      {toNumber(msg.attemptCount)} / {toNumber(msg.maxAttempts)}
                    </TableCell>
                    <TableCell className="max-w-xs truncate text-xs text-destructive" title={msg.lastError ?? undefined}>
                      {msg.lastError === DESTINATION_CHANGED
                        ? <span className="whitespace-normal">The provider or repository changed after this was queued. It cannot be sent. Create the ticket again if you still need it.</span>
                        : msg.lastError ?? '—'}
                    </TableCell>
                    <TableCell className="max-w-[180px] truncate font-mono text-[11px] text-muted-foreground" title={msg.idempotencyKey}>
                      {msg.idempotencyKey}
                    </TableCell>
                    <TableCell className="text-right">
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={isRetrying || msg.lastError === DESTINATION_CHANGED}
                        onClick={() => retryDeadLetterMutation.mutate(msg.id)}
                      >
                        <RotateCcw className="h-3.5 w-3.5" />
                        {isRetrying ? 'Retrying…' : 'Retry'}
                      </Button>
                    </TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>

          {deadLetterTotalPages > 1 && (
            <div className="flex items-center justify-between border-t pt-3 text-xs text-muted-foreground">
              <span>
                Page {deadLetterPage} of {deadLetterTotalPages} ({deadLetterTotal} total)
              </span>
              <div className="flex gap-2">
                <Button
                  size="sm"
                  variant="outline"
                  disabled={deadLetterPage <= 1}
                  onClick={() => setDeadLetterPage((p) => Math.max(1, p - 1))}
                >
                  Previous
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={deadLetterPage >= deadLetterTotalPages}
                  onClick={() => setDeadLetterPage((p) => Math.min(deadLetterTotalPages, p + 1))}
                >
                  Next
                </Button>
              </div>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
