import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ArrowRight, HeartPulse, Play, Radio, Save } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { AdvisoryAlertsCard } from '@/features/admin/AdvisoryAlertsCard'
import { formatDurationMs, formatJobInterval, jobStatusBadgeClass } from '@/features/admin/job-utils'
import { PackageScoringCard } from '@/features/admin/PackageScoringCard'
import { AdvisoryFeedsCard } from '@/features/integrations/AdvisoryFeedsCard'
import { usePackageHealthSettings } from '@/features/packages/PackageHealthBadges'
import { WatchlistRulesCard } from '@/features/watchlist/WatchlistRulesCard'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { formatDateTime, toNumber } from '@/lib/format'
import { Link } from '@/lib/router'

export function AdminFeedsSection() {
  const auth = useAuth()
  const queryClient = useQueryClient()
  const [feedback, setFeedback] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null)
  const [healthFeedback, setHealthFeedback] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null)
  const [healthEnabled, setHealthEnabled] = useState(true)
  const [abandonedDaysInput, setAbandonedDaysInput] = useState('730')

  const healthSettingsQuery = usePackageHealthSettings()

  useEffect(() => {
    if (healthSettingsQuery.data) {
      setHealthEnabled(healthSettingsQuery.data.enabled)
      setAbandonedDaysInput(String(toNumber(healthSettingsQuery.data.abandonedAfterDays) || 730))
    }
  }, [healthSettingsQuery.data])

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

  const runHealthSync = useMutation({
    mutationFn: async () => {
      const { error } = await apiClient.POST('/api/v1/admin/jobs/{jobName}/run', {
        params: { path: { jobName: 'PackageHealthSync' } },
      })
      if (error) {
        throw new Error(extractErrorMessage(error, 'Failed to queue PackageHealthSync'))
      }
    },
    onSuccess: () => {
      setHealthFeedback({ kind: 'ok', text: 'Manual PackageHealthSync run queued.' })
      void queryClient.invalidateQueries({ queryKey: ['admin', 'jobs'] })
      void queryClient.invalidateQueries({ queryKey: ['admin', 'job-runs'] })
    },
    onError: (err: Error) => {
      setHealthFeedback({ kind: 'err', text: err.message })
    },
  })

  const saveHealthSettings = useMutation({
    mutationFn: async () => {
      const parsedDays = Number.parseInt(abandonedDaysInput.trim(), 10)
      const { data, error } = await apiClient.PUT('/api/v1/package-health/settings', {
        body: {
          enabled: healthEnabled,
          abandonedAfterDays: Number.isNaN(parsedDays) ? 0 : parsedDays,
        },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to save package health settings'))
      }
      return data
    },
    onSuccess: (saved) => {
      setHealthEnabled(saved.enabled)
      setAbandonedDaysInput(String(toNumber(saved.abandonedAfterDays) || 730))
      setHealthFeedback({ kind: 'ok', text: 'Package health settings saved.' })
      void queryClient.invalidateQueries({ queryKey: ['package-health', 'settings'] })
      void queryClient.invalidateQueries({ queryKey: ['projects'] })
      void queryClient.invalidateQueries({ queryKey: ['packages'] })
    },
    onError: (err: Error) => {
      setHealthFeedback({ kind: 'err', text: err.message })
    },
  })

  const feedSync = jobsQuery.data?.jobs.find((j) => j.jobName === 'FeedSync')
  const packageHealthSync = jobsQuery.data?.jobs.find((j) => j.jobName === 'PackageHealthSync')

  return (
    <div className="space-y-6">
      <Card data-tour="admin.feed-sync">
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

      <Card data-tour="admin.package-health">
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div className="space-y-1">
            <CardTitle className="flex items-center gap-2 text-base">
              <HeartPulse className="h-4 w-4 text-primary" />
              Package Health (PackageHealthSync)
            </CardTitle>
            <CardDescription>
              Checks public nuget.org and npm registry metadata for deprecated, unlisted, abandoned,
              and typosquat packages. Information only — never creates findings or affects SLA.
            </CardDescription>
          </div>
          {auth.isAdmin && (
            <div className="flex flex-wrap items-center gap-2">
              <Button
                size="sm"
                variant="secondary"
                disabled={runHealthSync.isPending || packageHealthSync?.isRunning}
                onClick={() => runHealthSync.mutate()}
              >
                <Play className="h-3.5 w-3.5" />
                {runHealthSync.isPending
                  ? 'Queueing…'
                  : packageHealthSync?.isRunning
                    ? 'Running…'
                    : 'Run PackageHealthSync now'}
              </Button>
            </div>
          )}
        </CardHeader>

        <CardContent className="space-y-4">
          {packageHealthSync && (
            <div className="grid gap-3 rounded-md border bg-muted/20 p-4 text-xs sm:grid-cols-2 lg:grid-cols-4">
              <div className="space-y-1">
                <p className="text-muted-foreground">Schedule</p>
                <div className="flex items-center gap-1.5">
                  <Badge variant={packageHealthSync.enabled ? 'outline' : 'secondary'}>
                    {packageHealthSync.enabled ? 'Enabled' : 'Disabled'}
                  </Badge>
                  <span className="font-medium">{formatJobInterval(packageHealthSync.interval)}</span>
                </div>
              </div>

              <div className="space-y-1">
                <p className="text-muted-foreground">Last Status</p>
                <Badge
                  variant="outline"
                  className={jobStatusBadgeClass(
                    packageHealthSync.isRunning ? 'Running' : packageHealthSync.lastStatus,
                  )}
                >
                  {packageHealthSync.isRunning ? 'Running' : packageHealthSync.lastStatus ?? 'Never run'}
                </Badge>
              </div>

              <div className="space-y-1">
                <p className="text-muted-foreground">Last Run</p>
                <p className="font-medium">{formatDateTime(packageHealthSync.lastRunAt)}</p>
              </div>

              <div className="space-y-1">
                <p className="text-muted-foreground">Last Duration</p>
                <p className="font-medium">{formatDurationMs(packageHealthSync.lastDurationMs)}</p>
              </div>

              {packageHealthSync.lastError && (
                <div className="sm:col-span-2 lg:col-span-4 rounded border border-destructive/30 bg-destructive/5 px-3 py-2 text-destructive">
                  Last error: {packageHealthSync.lastError}
                </div>
              )}
            </div>
          )}

          {auth.isAdmin && (
            <form
              className="grid gap-4 rounded-md border p-4 sm:grid-cols-3 sm:items-end"
              onSubmit={(e) => {
                e.preventDefault()
                setHealthFeedback(null)
                saveHealthSettings.mutate()
              }}
            >
              <label className="flex h-9 cursor-pointer items-center gap-2 text-xs font-medium">
                <input
                  type="checkbox"
                  checked={healthEnabled}
                  disabled={healthSettingsQuery.isPending || saveHealthSettings.isPending}
                  onChange={(e) => setHealthEnabled(e.target.checked)}
                  className="h-4 w-4 rounded border-input"
                />
                <span>Enable package health checks</span>
              </label>

              <div className="space-y-1">
                <label
                  htmlFor="package-health-abandoned-days"
                  className="block text-xs font-medium text-muted-foreground"
                >
                  Abandoned threshold (days, 90–3650)
                </label>
                <Input
                  id="package-health-abandoned-days"
                  type="number"
                  min={90}
                  max={3650}
                  value={abandonedDaysInput}
                  disabled={healthSettingsQuery.isPending || saveHealthSettings.isPending}
                  onChange={(e) => setAbandonedDaysInput(e.target.value)}
                />
              </div>

              <div className="flex items-center justify-end gap-2">
                <Button
                  type="submit"
                  size="sm"
                  disabled={healthSettingsQuery.isPending || saveHealthSettings.isPending}
                >
                  <Save className="h-3.5 w-3.5" />
                  {saveHealthSettings.isPending ? 'Saving…' : 'Save settings'}
                </Button>
              </div>
            </form>
          )}

          {healthSettingsQuery.data?.updatedAtUtc && (
            <p className="text-xs text-muted-foreground">
              Last updated {formatDateTime(healthSettingsQuery.data.updatedAtUtc)}
              {healthSettingsQuery.data.updatedBy ? ` by ${healthSettingsQuery.data.updatedBy}` : ''}.
            </p>
          )}

          {healthFeedback && (
            <div
              role={healthFeedback.kind === 'err' ? 'alert' : 'status'}
              className={
                healthFeedback.kind === 'ok'
                  ? 'rounded-md border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-800'
                  : 'rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive'
              }
            >
              {healthFeedback.text}
            </div>
          )}
        </CardContent>
      </Card>

      <PackageScoringCard job={jobsQuery.data?.jobs.find((j) => j.jobName === 'PackageScoreSync')} />
      <AdvisoryAlertsCard />
      <AdvisoryFeedsCard />
      <WatchlistRulesCard />
    </div>
  )
}
