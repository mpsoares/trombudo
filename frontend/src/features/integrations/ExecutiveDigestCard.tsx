import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { CalendarClock, Camera } from 'lucide-react'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { formatDateTime, formatGrade, gradeBadgeClass, toNumber } from '@/lib/format'

type DayOfWeek = components['schemas']['DayOfWeek']

const DAYS_OF_WEEK: DayOfWeek[] = [
  'Monday',
  'Tuesday',
  'Wednesday',
  'Thursday',
  'Friday',
  'Saturday',
  'Sunday',
]

export function ExecutiveDigestCard() {
  const auth = useAuth()
  const queryClient = useQueryClient()

  const [enabled, setEnabled] = useState(false)
  const [day, setDay] = useState<DayOfWeek>('Monday')
  const [hour, setHour] = useState(8)
  const [staleDays, setStaleDays] = useState(14)
  const [feedback, setFeedback] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null)

  const digestQuery = useQuery({
    queryKey: ['executive-digest-settings'],
    enabled: auth.isAdmin,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/integrations/executive-digest')
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load digest settings'))
      }
      return data
    },
  })

  useEffect(() => {
    if (!digestQuery.data) return
    setEnabled(digestQuery.data.enabled)
    setDay(digestQuery.data.dayOfWeek)
    setHour(toNumber(digestQuery.data.hourUtc))
    setStaleDays(toNumber(digestQuery.data.staleDaysThreshold))
  }, [digestQuery.data])

  const saveMutation = useMutation({
    mutationFn: async () => {
      const { data, error } = await apiClient.PUT('/api/v1/integrations/executive-digest', {
        body: {
          enabled,
          dayOfWeek: day,
          hourUtc: hour,
          staleDaysThreshold: staleDays,
        },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to save digest schedule'))
      }
      return data
    },
    onSuccess: () => {
      setFeedback({ kind: 'ok', text: 'Weekly Executive Digest schedule saved.' })
      void queryClient.invalidateQueries({ queryKey: ['executive-digest-settings'] })
    },
    onError: (err) => {
      setFeedback({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Failed to save schedule',
      })
    },
  })

  const sendMutation = useMutation({
    mutationFn: async () => {
      const { data, error } = await apiClient.POST('/api/v1/integrations/executive-digest/send-now')
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to trigger executive digest'))
      }
      return data
    },
    onSuccess: (res) => {
      setFeedback({ kind: 'ok', text: res.message })
      void queryClient.invalidateQueries({ queryKey: ['notifications'] })
      void queryClient.invalidateQueries({ queryKey: ['executive-digest-settings'] })
    },
    onError: (err) => {
      setFeedback({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Failed to trigger executive digest',
      })
    },
  })

  return (
    <Card data-tour="digest">
      <CardHeader className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <CardTitle className="flex items-center gap-2 text-base">
            <CalendarClock className="h-4 w-4 text-primary" />
            Weekly Executive Digest
          </CardTitle>
          <CardDescription>
            Schedule the weekly organization posture snapshot (Health Grade, Open Critical/High/KEV,
            Overdue SLAs, Top Quick Win, and Stale Repos) or record one now. Snapshots
            appear in everyone's Notifications. They are not e-mailed.
          </CardDescription>
        </div>
        {digestQuery.data?.lastSentAt && (
          <Badge variant="secondary" className="w-fit text-[11px]">
            Last recorded: {formatDateTime(digestQuery.data.lastSentAt)}
          </Badge>
        )}
      </CardHeader>
      <CardContent>
        {!auth.isAdmin ? (
          <p className="text-xs text-muted-foreground">
            Sign in as an <strong>Admin</strong> to configure or trigger the Weekly Executive Digest schedule.
          </p>
        ) : digestQuery.isPending ? (
          <p className="text-xs text-muted-foreground">Loading digest schedule…</p>
        ) : digestQuery.isError ? (
          <div className="rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive">
            {digestQuery.error instanceof Error ? digestQuery.error.message : 'Failed to load digest settings'}
          </div>
        ) : (
          <div className="space-y-4">
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <label className="inline-flex cursor-pointer items-center gap-2 rounded-md border px-3 py-2 text-xs font-medium">
                <input
                  type="checkbox"
                  checked={enabled}
                  onChange={(e) => setEnabled(e.target.checked)}
                  className="h-4 w-4 accent-primary"
                />
                <span>Enable weekly digest</span>
              </label>

              <div className="space-y-1">
                <label htmlFor="digest-day" className="text-xs font-medium text-muted-foreground">
                  Day of Week
                </label>
                <Select
                  id="digest-day"
                  value={day}
                  onChange={(e) => setDay(e.target.value as DayOfWeek)}
                >
                  {DAYS_OF_WEEK.map((d) => (
                    <option key={d} value={d}>
                      {d}
                    </option>
                  ))}
                </Select>
              </div>

              <div className="space-y-1">
                <label htmlFor="digest-hour" className="text-xs font-medium text-muted-foreground">
                  Hour (UTC)
                </label>
                <Select
                  id="digest-hour"
                  value={String(hour)}
                  onChange={(e) => setHour(Number(e.target.value))}
                >
                  {Array.from({ length: 24 }, (_, h) => (
                    <option key={h} value={h}>
                      {String(h).padStart(2, '0')}:00 UTC
                    </option>
                  ))}
                </Select>
              </div>

              <div className="space-y-1">
                <label htmlFor="digest-stale" className="text-xs font-medium text-muted-foreground">
                  Stale Repo Threshold (days)
                </label>
                <Input
                  id="digest-stale"
                  type="number"
                  min={1}
                  max={365}
                  value={staleDays}
                  onChange={(e) => setStaleDays(Math.max(1, Number(e.target.value) || 14))}
                />
              </div>
            </div>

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

            <div className="flex flex-wrap items-center gap-2">
              <Button
                type="button"
                size="sm"
                disabled={saveMutation.isPending}
                onClick={() => saveMutation.mutate()}
              >
                {saveMutation.isPending ? 'Saving…' : 'Save Schedule'}
              </Button>
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={sendMutation.isPending}
                onClick={() => sendMutation.mutate()}
              >
                <Camera className="mr-1.5 h-3.5 w-3.5" />
                {sendMutation.isPending ? 'Recording…' : 'Record snapshot'}
              </Button>
            </div>

            {sendMutation.data && (
              <div className="rounded-md border bg-muted/30 p-3 text-xs">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-semibold">Latest Digest Snapshot:</span>
                  <Badge
                    variant="outline"
                    className={gradeBadgeClass(sendMutation.data.snapshot.healthGrade)}
                  >
                    Grade{' '}
                    {formatGrade(
                      sendMutation.data.snapshot.healthGrade,
                      sendMutation.data.snapshot.healthScore,
                    )}
                  </Badge>
                  <span>
                    {toNumber(sendMutation.data.snapshot.activeProjectsCount)} projects ·{' '}
                    {toNumber(sendMutation.data.snapshot.openTotal)} open (
                    {toNumber(sendMutation.data.snapshot.openCritical)}C /{' '}
                    {toNumber(sendMutation.data.snapshot.openHigh)}H /{' '}
                    {toNumber(sendMutation.data.snapshot.kevOpenCount)} KEV) ·{' '}
                    {toNumber(sendMutation.data.snapshot.overdueSlaCount)} overdue SLA
                  </span>
                </div>
                {sendMutation.data.snapshot.topQuickWin && (
                  <p className="mt-1 text-muted-foreground">
                    Top Quick Win:{' '}
                    <code className="font-mono text-foreground">
                      {sendMutation.data.snapshot.topQuickWin}
                    </code>
                  </p>
                )}
              </div>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  )
}
