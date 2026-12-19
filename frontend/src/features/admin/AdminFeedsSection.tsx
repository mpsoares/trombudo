import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ArrowRight, Play, Radio } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { formatDurationMs, formatJobInterval, jobStatusBadgeClass } from '@/features/admin/job-utils'
import { AdvisoryFeedsCard } from '@/features/integrations/AdvisoryFeedsCard'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { formatDateTime } from '@/lib/format'
import { Link } from '@/lib/router'

export function AdminFeedsSection() {
  const auth = useAuth()
  const queryClient = useQueryClient()
  const [feedback, setFeedback] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null)

  const jobsQuery = useQuery({
    queryKey: ['admin', 'jobs'],
    enabled: auth.isAdmin,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/admin/jobs')
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load job status'))
      }
      return data
    },
  })

  const runFeedSync = useMutation({
    mutationFn: async () => {
      const { error } = await apiClient.POST('/api/v1/admin/jobs/{jobName}/run', {
        params: { path: { jobName: 'FeedSync' } },
      })
      if (error) {
        throw new Error(extractErrorMessage(error, 'Failed to queue FeedSync'))
      }
    },
    onSuccess: () => {
      setFeedback({ kind: 'ok', text: 'Manual FeedSync run queued.' })
      void queryClient.invalidateQueries({ queryKey: ['admin', 'jobs'] })
      void queryClient.invalidateQueries({ queryKey: ['admin', 'job-runs'] })
    },
    onError: (err: Error) => {
      setFeedback({ kind: 'err', text: err.message })
    },
  })

  const feedSync = jobsQuery.data?.jobs.find((j) => j.jobName === 'FeedSync')

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div className="space-y-1">
            <CardTitle className="flex items-center gap-2 text-base">
              <Radio className="h-4 w-4 text-primary" />
              Vulnerability &amp; Enrichment Feeds (FeedSync)
            </CardTitle>
            <CardDescription>
              Refreshes OSV / GitHub Security Advisories, CISA KEV, and FIRST EPSS enrichment data
              for stored package inventories.
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button
              size="sm"
              variant="secondary"
              disabled={runFeedSync.isPending || feedSync?.isRunning}
              onClick={() => runFeedSync.mutate()}
            >
              <Play className="h-3.5 w-3.5" />
              {runFeedSync.isPending ? 'Queueing…' : feedSync?.isRunning ? 'Running…' : 'Run FeedSync now'}
            </Button>
            <Link
              to="/admin/operations"
              className="inline-flex h-9 items-center gap-1.5 rounded-md border bg-background px-3 text-xs font-medium hover:bg-accent hover:text-accent-foreground"
            >
              Run history
              <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          </div>
        </CardHeader>

        <CardContent className="space-y-3">
          {jobsQuery.isPending && <p className="text-xs text-muted-foreground">Loading FeedSync status…</p>}
          {jobsQuery.isError && (
            <div className="rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive">
              {jobsQuery.error instanceof Error ? jobsQuery.error.message : 'Failed to load FeedSync status'}
            </div>
          )}

          {feedSync && (
            <div className="grid gap-3 rounded-md border bg-muted/20 p-4 text-xs sm:grid-cols-2 lg:grid-cols-4">
              <div className="space-y-1">
                <p className="text-muted-foreground">Schedule</p>
                <div className="flex items-center gap-1.5">
                  <Badge variant={feedSync.enabled ? 'outline' : 'secondary'}>
                    {feedSync.enabled ? 'Enabled' : 'Disabled'}
                  </Badge>
                  <span className="font-medium">{formatJobInterval(feedSync.interval)}</span>
                </div>
              </div>

              <div className="space-y-1">
                <p className="text-muted-foreground">Last Status</p>
                <Badge variant="outline" className={jobStatusBadgeClass(feedSync.isRunning ? 'Running' : feedSync.lastStatus)}>
                  {feedSync.isRunning ? 'Running' : feedSync.lastStatus ?? 'Never run'}
                </Badge>
              </div>

              <div className="space-y-1">
                <p className="text-muted-foreground">Last Run</p>
                <p className="font-medium">{formatDateTime(feedSync.lastRunAt)}</p>
              </div>

              <div className="space-y-1">
                <p className="text-muted-foreground">Last Duration</p>
                <p className="font-medium">{formatDurationMs(feedSync.lastDurationMs)}</p>
              </div>

              {feedSync.lastError && (
                <div className="sm:col-span-2 lg:col-span-4 rounded border border-destructive/30 bg-destructive/5 px-3 py-2 text-destructive">
                  Last error: {feedSync.lastError}
                </div>
              )}
            </div>
          )}

          {feedback && (
            <div
              role={feedback.kind === 'err' ? 'alert' : 'status'}
              className={
                feedback.kind === 'ok'
                  ? 'rounded-md border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-800'
                  : 'rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive'
              }
            >
              {feedback.text}
            </div>
          )}
        </CardContent>
      </Card>

      <AdvisoryFeedsCard />
    </div>
  )
}
