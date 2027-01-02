import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { BellRing, Save } from 'lucide-react'
import type { components } from '@/api/schema'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Select } from '@/components/ui/select'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { formatDateTime } from '@/lib/format'

type Settings = components['schemas']['UpdateAdvisoryAlertSettingsRequest']
type Threshold = Settings['minAlertSeverity']

const LIMITS: Record<Threshold, string> = {
  KevOnly: 'Known exploited (KEV) only',
  Critical: 'Critical',
  High: 'High and above',
  Medium: 'Medium and above',
  Low: 'Low and above',
}

const queryKey = ['advisory-alerts', 'settings']

export function AdvisoryAlertsCard() {
  const { isAdmin } = useAuth()
  const queryClient = useQueryClient()
  const [draft, setDraft] = useState<Settings | null>(null)
  const [feedback, setFeedback] = useState<{ ok: boolean; text: string } | null>(null)
  const settings = useQuery({
    queryKey,
    enabled: isAdmin,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/advisory-alerts/settings')
      if (error || !data) throw new Error(extractErrorMessage(error, 'Failed to load the alert settings'))
      return data
    },
  })

  useEffect(() => {
    if (!settings.data) return
    const { minAlertSeverity, alertOnKev, emailEnabled, notifyProjectOwnerEmail, includeThirdPartyProjects } = settings.data
    setDraft({ minAlertSeverity, alertOnKev, emailEnabled, notifyProjectOwnerEmail, includeThirdPartyProjects })
  }, [settings.data])

  const save = useMutation({
    mutationFn: async (body: Settings) => {
      const { error } = await apiClient.PUT('/api/v1/advisory-alerts/settings', { body })
      if (error) throw new Error(extractErrorMessage(error, 'Failed to save the alert settings'))
    },
    onSuccess: () => {
      setFeedback({ ok: true, text: 'Alert settings saved.' })
      void queryClient.invalidateQueries({ queryKey })
    },
    onError: (error: Error) => setFeedback({ ok: false, text: error.message }),
  })

  if (!isAdmin) return null
  const mailReady = settings.data?.emailState === 'Ready'

  const toggle = (key: Exclude<keyof Settings, 'minAlertSeverity'>, label: string, disabled = false) =>
    draft && (
      <label className="flex cursor-pointer items-center gap-2 font-medium">
        <input
          type="checkbox"
          className="h-4 w-4 rounded border-input"
          checked={draft[key]}
          disabled={save.isPending || disabled}
          onChange={(e) => setDraft({ ...draft, [key]: e.target.checked })}
        />
        {label}
      </label>
    )

  return (
    <Card data-tour="admin.advisory-alerts">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <BellRing className="h-4 w-4 text-primary" />
          Continuous SBOM Alerts
        </CardTitle>
        <CardDescription>
          Every Active Scan checks the stored packages of all projects against new advisories. This decides which new
          vulnerabilities raise an alert, without a new upload. Suppressed findings never do.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4 text-xs">
        {settings.isError && <p role="alert" className="text-destructive">{settings.error.message}</p>}
        {draft && (
          <form
            className="flex flex-wrap items-end justify-between gap-4 rounded-md border p-4"
            onSubmit={(e) => {
              e.preventDefault()
              setFeedback(null)
              save.mutate(draft)
            }}
          >
            <div className="space-y-2">
              <label className="flex flex-wrap items-center gap-2 font-medium">
                Alert from severity
                <Select
                  className="w-56"
                  value={draft.minAlertSeverity}
                  disabled={save.isPending}
                  onChange={(e) => setDraft({ ...draft, minAlertSeverity: e.target.value as Threshold })}
                >
                  {Object.entries(LIMITS).map(([value, label]) => (
                    <option key={value} value={value}>{label}</option>
                  ))}
                </Select>
              </label>
              {draft.minAlertSeverity !== 'KevOnly' &&
                toggle('alertOnKev', 'Also alert below that severity when a vulnerability is known to be exploited (KEV)')}
              {toggle('includeThirdPartyProjects', 'Include third-party (vendor) projects')}
              {toggle('emailEnabled', 'Send e-mails: one per Active Scan to the e-mail contacts', !mailReady && !draft.emailEnabled)}
              {toggle('notifyProjectOwnerEmail', 'Also e-mail the owner of a project about their own projects', !draft.emailEnabled)}
              {!mailReady && (
                <p className="text-amber-800">
                  {settings.data?.emailState === 'Invalid' ? 'The mail server is set up wrongly' : 'The mail server is not set up'}, so
                  no e-mail goes out.
                </p>
              )}
              <p className="text-muted-foreground">E-mails give numbers and a link. They name no project, package or vulnerability.</p>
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
