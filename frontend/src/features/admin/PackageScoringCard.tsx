import { useEffect, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Gauge, Play, Save } from 'lucide-react'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { formatJobInterval, jobStatusBadgeClass } from '@/features/admin/job-utils'
import { usePackageScoreSettings } from '@/features/packages/PackageScores'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { formatDateTime } from '@/lib/format'

type Settings = components['schemas']['UpdatePackageScoreSettingsRequest']
type Job = components['schemas']['JobSummary']

const SWITCHES: { key: keyof Settings; label: string }[] = [
  { key: 'enabled', label: 'Score packages' },
  { key: 'depsDevEnabled', label: 'Ask deps.dev (releases, source code, OpenSSF Scorecard)' },
  { key: 'registryDownloadsEnabled', label: 'Ask npm and NuGet for download counts' },
]

export function PackageScoringCard({ job }: { job?: Job }) {
  const { isAdmin } = useAuth()
  const queryClient = useQueryClient()
  const settings = usePackageScoreSettings()
  const [draft, setDraft] = useState<Settings>({ enabled: true, depsDevEnabled: true, registryDownloadsEnabled: true })
  const [feedback, setFeedback] = useState<{ ok: boolean; text: string } | null>(null)

  useEffect(() => {
    if (settings.data) setDraft(settings.data)
  }, [settings.data])

  const onError = (error: Error) => setFeedback({ ok: false, text: error.message })
  const run = useMutation({
    mutationFn: async () => {
      const { error } = await apiClient.POST('/api/v1/admin/jobs/{jobName}/run', { params: { path: { jobName: 'PackageScoreSync' } } })
      if (error) throw new Error(extractErrorMessage(error, 'Failed to queue PackageScoreSync'))
    },
    onSuccess: () => {
      setFeedback({ ok: true, text: 'Manual PackageScoreSync run queued.' })
      void queryClient.invalidateQueries({ queryKey: ['admin', 'jobs'] })
      void queryClient.invalidateQueries({ queryKey: ['admin', 'job-runs'] })
    },
    onError,
  })
  const save = useMutation({
    mutationFn: async () => {
      const { enabled, depsDevEnabled, registryDownloadsEnabled } = draft
      const { error } = await apiClient.PUT('/api/v1/package-scoring/settings', { body: { enabled, depsDevEnabled, registryDownloadsEnabled } })
      if (error) throw new Error(extractErrorMessage(error, 'Failed to save package scoring settings'))
    },
    onSuccess: () => {
      setFeedback({ ok: true, text: 'Package scoring settings saved.' })
      for (const key of ['package-scoring', 'projects', 'packages']) void queryClient.invalidateQueries({ queryKey: [key] })
    },
    onError,
  })

  return (
    <Card data-tour="admin.package-scoring">
      <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="space-y-1">
          <CardTitle className="flex items-center gap-2 text-base">
            <Gauge className="h-4 w-4 text-primary" />
            Package Scoring (PackageScoreSync)
          </CardTitle>
          <CardDescription>
            Scores every package for security, activity, popularity and quality. Information only: it changes no
            finding, deadline or gate. Names and versions of packages are sent to the public services below, also of
            private ones.
          </CardDescription>
        </div>
        {isAdmin && (
          <Button size="sm" variant="secondary" disabled={run.isPending || job?.isRunning} onClick={() => run.mutate()}>
            <Play className="h-3.5 w-3.5" />
            {run.isPending ? 'Queueing…' : job?.isRunning ? 'Running…' : 'Run PackageScoreSync now'}
          </Button>
        )}
      </CardHeader>
      <CardContent className="space-y-4 text-xs">
        {job && (
          <p className="flex flex-wrap items-center gap-2 text-muted-foreground">
            <Badge variant={job.enabled ? 'outline' : 'secondary'}>{job.enabled ? 'Enabled' : 'Disabled'}</Badge>
            {formatJobInterval(job.interval)}
            <Badge variant="outline" className={jobStatusBadgeClass(job.isRunning ? 'Running' : job.lastStatus)}>
              {job.isRunning ? 'Running' : (job.lastStatus ?? 'Never run')}
            </Badge>
            {job.lastRunAt && <span>Last run {formatDateTime(job.lastRunAt)}</span>}
            {job.lastError && <span className="text-destructive">{job.lastError}</span>}
          </p>
        )}
        {settings.isError && <p className="text-destructive">{settings.error.message}</p>}
        {isAdmin && settings.data && (
          <form
            className="flex flex-wrap items-end justify-between gap-4 rounded-md border p-4"
            onSubmit={(e) => {
              e.preventDefault()
              setFeedback(null)
              save.mutate()
            }}
          >
            <div className="space-y-2">
              {SWITCHES.map((s) => (
                <label key={s.key} className="flex cursor-pointer items-center gap-2 font-medium">
                  <input
                    type="checkbox"
                    className="h-4 w-4 rounded border-input"
                    checked={draft[s.key]}
                    disabled={save.isPending || (s.key !== 'enabled' && !draft.enabled)}
                    onChange={(e) => setDraft({ ...draft, [s.key]: e.target.checked })}
                  />
                  {s.label}
                </label>
              ))}
            </div>
            <Button type="submit" size="sm" disabled={save.isPending}>
              <Save className="h-3.5 w-3.5" />
              {save.isPending ? 'Saving…' : 'Save settings'}
            </Button>
          </form>
        )}
        {settings.data?.updatedAtUtc && (
          <p className="text-muted-foreground">
            Last updated {formatDateTime(settings.data.updatedAtUtc)}
            {settings.data.updatedBy ? ` by ${settings.data.updatedBy}` : ''}.
          </p>
        )}
        {feedback && (
          <p role={feedback.ok ? 'status' : 'alert'} className={feedback.ok ? 'text-emerald-800' : 'text-destructive'}>
            {feedback.text}
          </p>
        )}
      </CardContent>
    </Card>
  )
}
