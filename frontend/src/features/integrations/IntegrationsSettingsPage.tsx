import { AdvisoryFeedsCard } from './AdvisoryFeedsCard'
import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Bell, CheckCircle2, Lock, Play, RefreshCw, Send, Ticket } from 'lucide-react'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { toNumber } from '@/lib/format'

type FindingSeverity = components['schemas']['FindingSeverity']

export function IntegrationsSettingsPage() {
  const auth = useAuth()
  const queryClient = useQueryClient()

  const [selectedProjectId, setSelectedProjectId] = useState<string>('')

  // Teams form state
  const [teamsEnabled, setTeamsEnabled] = useState(false)
  const [teamsUrl, setTeamsUrl] = useState('')
  const [teamsMinSeverity, setTeamsMinSeverity] = useState<FindingSeverity>('High')
  const [teamsEpssThreshold, setTeamsEpssThreshold] = useState('0.5')
  const [teamsNotifyReq, setTeamsNotifyReq] = useState(true)
  const [teamsNotifyExp, setTeamsNotifyExp] = useState(true)
  const [teamsFeedback, setTeamsFeedback] = useState<{ kind: 'ok' | 'err'; text: string } | null>(
    null,
  )

  // Azure DevOps form state
  const [azdoEnabled, setAzdoEnabled] = useState(false)
  const [azdoOrgUrl, setAzdoOrgUrl] = useState('')
  const [azdoProject, setAzdoProject] = useState('')
  const [azdoWorkItemType, setAzdoWorkItemType] = useState('Bug')
  const [azdoAreaPath, setAzdoAreaPath] = useState('')
  const [azdoIterationPath, setAzdoIterationPath] = useState('')
  const [azdoPat, setAzdoPat] = useState('')
  const [azdoHasPat, setAzdoHasPat] = useState(false)
  const [azdoAutoCreate, setAzdoAutoCreate] = useState(false)
  const [azdoMinSeverity, setAzdoMinSeverity] = useState<FindingSeverity>('Critical')
  const [azdoOnKev, setAzdoOnKev] = useState(true)
  const [azdoEpssThreshold, setAzdoEpssThreshold] = useState('0.7')
  const [azdoFeedback, setAzdoFeedback] = useState<{ kind: 'ok' | 'err'; text: string } | null>(
    null,
  )

  // Operations feedback
  const [opsFeedback, setOpsFeedback] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null)

  const projectsQuery = useQuery({
    queryKey: ['projects', 'selector'],
    enabled: auth.isAdmin,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/projects', {
        params: { query: { page: 1, pageSize: 200 } },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load projects'))
      }
      return data.items
    },
  })

  const teamsQuery = useQuery({
    queryKey: ['integrations', 'teams'],
    enabled: auth.isAdmin,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/integrations/teams')
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load Teams configurations'))
      }
      return data
    },
  })

  const azdoQuery = useQuery({
    queryKey: ['integrations', 'azure-devops'],
    enabled: auth.isAdmin,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/integrations/azure-devops')
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load Azure DevOps configurations'))
      }
      return data
    },
  })

  // Hydrate forms when scope or fetched configs change
  useEffect(() => {
    const scopeId = selectedProjectId || null
    const teamsCfg = (teamsQuery.data ?? []).find((c) => (c.projectId ?? null) === scopeId)
    if (teamsCfg) {
      setTeamsEnabled(teamsCfg.enabled)
      setTeamsUrl(teamsCfg.webhookUrl)
      setTeamsMinSeverity(teamsCfg.minimumSeverity)
      setTeamsEpssThreshold(String(toNumber(teamsCfg.epssThreshold)))
      setTeamsNotifyReq(teamsCfg.notifyOnSuppressionRequested)
      setTeamsNotifyExp(teamsCfg.notifyOnSuppressionExpiringSoon)
    } else {
      setTeamsEnabled(false)
      setTeamsUrl('')
      setTeamsMinSeverity('High')
      setTeamsEpssThreshold('0.5')
      setTeamsNotifyReq(true)
      setTeamsNotifyExp(true)
    }
    setTeamsFeedback(null)
  }, [selectedProjectId, teamsQuery.data])

  useEffect(() => {
    const scopeId = selectedProjectId || null
    const azdoCfg = (azdoQuery.data ?? []).find((c) => (c.projectId ?? null) === scopeId)
    if (azdoCfg) {
      setAzdoEnabled(azdoCfg.enabled)
      setAzdoOrgUrl(azdoCfg.organizationUrl)
      setAzdoProject(azdoCfg.azureProject)
      setAzdoWorkItemType(azdoCfg.workItemType)
      setAzdoAreaPath(azdoCfg.areaPath ?? '')
      setAzdoIterationPath(azdoCfg.iterationPath ?? '')
      setAzdoHasPat(azdoCfg.hasPersonalAccessToken)
      setAzdoPat('')
      setAzdoAutoCreate(azdoCfg.autoCreateEnabled)
      setAzdoMinSeverity(azdoCfg.autoCreateMinSeverity)
      setAzdoOnKev(azdoCfg.autoCreateOnKev)
      setAzdoEpssThreshold(String(toNumber(azdoCfg.autoCreateEpssThreshold)))
    } else {
      setAzdoEnabled(false)
      setAzdoOrgUrl('')
      setAzdoProject('')
      setAzdoWorkItemType('Bug')
      setAzdoAreaPath('')
      setAzdoIterationPath('')
      setAzdoHasPat(false)
      setAzdoPat('')
      setAzdoAutoCreate(false)
      setAzdoMinSeverity('Critical')
      setAzdoOnKev(true)
      setAzdoEpssThreshold('0.7')
    }
    setAzdoFeedback(null)
  }, [selectedProjectId, azdoQuery.data])

  const saveTeamsMutation = useMutation({
    mutationFn: async () => {
      const { data, error } = await apiClient.PUT('/api/v1/integrations/teams', {
        body: {
          projectId: selectedProjectId || null,
          enabled: teamsEnabled,
          webhookUrl: teamsUrl.trim(),
          minimumSeverity: teamsMinSeverity,
          epssThreshold: Number(teamsEpssThreshold),
          notifyOnSuppressionRequested: teamsNotifyReq,
          notifyOnSuppressionExpiringSoon: teamsNotifyExp,
        },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to save Teams webhook settings'))
      }
      return data
    },
    onSuccess: () => {
      setTeamsFeedback({ kind: 'ok', text: 'Teams webhook settings saved.' })
      void queryClient.invalidateQueries({ queryKey: ['integrations', 'teams'] })
    },
    onError: (err) => {
      setTeamsFeedback({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Failed to save Teams webhook settings',
      })
    },
  })

  const testTeamsMutation = useMutation({
    mutationFn: async () => {
      const { data, error } = await apiClient.POST('/api/v1/integrations/teams/test', {
        body: {
          projectId: selectedProjectId || null,
          webhookUrl: teamsUrl.trim() || null,
        },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Test webhook delivery failed'))
      }
      return data
    },
    onSuccess: (res) => {
      setTeamsFeedback({ kind: 'ok', text: res.message })
    },
    onError: (err) => {
      setTeamsFeedback({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Test webhook delivery failed',
      })
    },
  })

  const saveAzdoMutation = useMutation({
    mutationFn: async () => {
      const { data, error } = await apiClient.PUT('/api/v1/integrations/azure-devops', {
        body: {
          projectId: selectedProjectId || null,
          enabled: azdoEnabled,
          organizationUrl: azdoOrgUrl.trim(),
          azureProject: azdoProject.trim(),
          workItemType: azdoWorkItemType.trim() || 'Bug',
          areaPath: azdoAreaPath.trim() || null,
          iterationPath: azdoIterationPath.trim() || null,
          personalAccessToken: azdoPat.trim() || null,
          autoCreateEnabled: azdoAutoCreate,
          autoCreateMinSeverity: azdoMinSeverity,
          autoCreateOnKev: azdoOnKev,
          autoCreateEpssThreshold: Number(azdoEpssThreshold),
        },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to save Azure DevOps settings'))
      }
      return data
    },
    onSuccess: (saved) => {
      setAzdoPat('')
      setAzdoHasPat(saved.hasPersonalAccessToken)
      setAzdoFeedback({ kind: 'ok', text: 'Azure DevOps settings saved.' })
      void queryClient.invalidateQueries({ queryKey: ['integrations', 'azure-devops'] })
    },
    onError: (err) => {
      setAzdoFeedback({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Failed to save Azure DevOps settings',
      })
    },
  })

  const runScanMutation = useMutation({
    mutationFn: async () => {
      const { data, error } = await apiClient.POST('/api/v1/scanning/run')
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Active scan failed'))
      }
      return data
    },
    onSuccess: (res) => {
      setOpsFeedback({
        kind: 'ok',
        text: res.lockAcquired
          ? `Active scan finished: ${toNumber(res.distinctPackagesEvaluated)} packages, ${toNumber(res.projectsScanned)} projects, ${toNumber(res.newFindings)} new findings, ${toNumber(res.outboxEventsEnqueued)} outbox events.`
          : 'Active scan skipped (another instance holds the PostgreSQL advisory lock).',
      })
      void queryClient.invalidateQueries({ queryKey: ['projects'] })
    },
    onError: (err) => {
      setOpsFeedback({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Active scan failed',
      })
    },
  })

  const dispatchOutboxMutation = useMutation({
    mutationFn: async () => {
      const { data, error } = await apiClient.POST('/api/v1/integrations/outbox/dispatch')
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Outbox dispatch failed'))
      }
      return data
    },
    onSuccess: (res) => {
      setOpsFeedback({
        kind: 'ok',
        text: `Outbox dispatch complete: ${toNumber(res.claimed)} claimed, ${toNumber(res.dispatched)} delivered, ${toNumber(res.failed)} failed.`,
      })
    },
    onError: (err) => {
      setOpsFeedback({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Outbox dispatch failed',
      })
    },
  })

  if (!auth.isAdmin) {
    return (
      <Card>
        <CardContent className="flex flex-col items-center justify-center gap-3 py-14 text-center">
          <Lock className="h-10 w-10 text-muted-foreground/60" />
          <p className="text-base font-semibold">Admin Role Required</p>
          <p className="max-w-md text-sm text-muted-foreground">
            Integration settings and active scan triggers are restricted to Admins.
            {auth.devAuthEnabled
              ? ' Switch to Admin using the Dev Role switcher in the top bar.'
              : ''}
          </p>
        </CardContent>
      </Card>
    )
  }

  return (
    <div className="space-y-6">
      <AdvisoryFeedsCard />

      {/* Scope selector */}
      <Card>
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <CardTitle className="text-base">Configuration Scope</CardTitle>
            <CardDescription>
              Configure global defaults or override Teams and Azure DevOps settings per project.
            </CardDescription>
          </div>
          <Select
            aria-label="Integration configuration scope"
            value={selectedProjectId}
            onChange={(e) => setSelectedProjectId(e.target.value)}
            className="sm:w-72"
          >
            <option value="">Global Default (all projects)</option>
            {(projectsQuery.data ?? []).map((p) => (
              <option key={p.id} value={p.id}>
                {p.name} ({p.slug})
              </option>
            ))}
          </Select>
        </CardHeader>
      </Card>

      <div className="grid gap-6 lg:grid-cols-2">
        {/* Microsoft Teams Webhook */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <Bell className="h-4 w-4 text-primary" />
              Microsoft Teams Incoming Webhook
            </CardTitle>
            <CardDescription>
              Send Adaptive Card alerts for new critical findings, EPSS spikes, and suppression
              events.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <form
              className="space-y-4"
              onSubmit={(e) => {
                e.preventDefault()
                saveTeamsMutation.mutate()
              }}
            >
              <label className="flex cursor-pointer items-center gap-2 text-sm font-medium">
                <input
                  type="checkbox"
                  checked={teamsEnabled}
                  onChange={(e) => setTeamsEnabled(e.target.checked)}
                  className="h-4 w-4 rounded border-input"
                />
                Enable Teams notifications for this scope
              </label>

              <div className="space-y-1.5">
                <label htmlFor="teams-url" className="text-sm font-medium">
                  Webhook URL *
                </label>
                <Input
                  id="teams-url"
                  type="url"
                  required
                  value={teamsUrl}
                  onChange={(e) => setTeamsUrl(e.target.value)}
                  placeholder="https://outlook.office.com/webhook/..."
                />
              </div>

              <div className="grid gap-3 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <label htmlFor="teams-sev" className="text-sm font-medium">
                    Minimum Severity
                  </label>
                  <Select
                    id="teams-sev"
                    value={teamsMinSeverity}
                    onChange={(e) => setTeamsMinSeverity(e.target.value as FindingSeverity)}
                  >
                    <option value="Critical">Critical</option>
                    <option value="High">High</option>
                    <option value="Medium">Medium</option>
                    <option value="Low">Low</option>
                  </Select>
                </div>

                <div className="space-y-1.5">
                  <label htmlFor="teams-epss" className="text-sm font-medium">
                    EPSS Threshold (0–1)
                  </label>
                  <Input
                    id="teams-epss"
                    type="number"
                    min="0"
                    max="1"
                    step="0.05"
                    value={teamsEpssThreshold}
                    onChange={(e) => setTeamsEpssThreshold(e.target.value)}
                  />
                </div>
              </div>

              <div className="space-y-2 rounded-md border bg-muted/30 p-3 text-xs">
                <label className="flex cursor-pointer items-center gap-2">
                  <input
                    type="checkbox"
                    checked={teamsNotifyReq}
                    onChange={(e) => setTeamsNotifyReq(e.target.checked)}
                    className="h-4 w-4 rounded border-input"
                  />
                  Notify when a developer submits a suppression request
                </label>
                <label className="flex cursor-pointer items-center gap-2">
                  <input
                    type="checkbox"
                    checked={teamsNotifyExp}
                    onChange={(e) => setTeamsNotifyExp(e.target.checked)}
                    className="h-4 w-4 rounded border-input"
                  />
                  Notify when an approved suppression is expiring soon
                </label>
              </div>

              {teamsFeedback && (
                <div
                  className={
                    teamsFeedback.kind === 'ok'
                      ? 'rounded-md border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-800'
                      : 'rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive'
                  }
                >
                  {teamsFeedback.text}
                </div>
              )}

              <div className="flex flex-wrap gap-2">
                <Button type="submit" disabled={saveTeamsMutation.isPending}>
                  {saveTeamsMutation.isPending ? 'Saving…' : 'Save Teams Config'}
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  disabled={testTeamsMutation.isPending || !teamsUrl.trim()}
                  onClick={() => testTeamsMutation.mutate()}
                >
                  <Send className="h-3.5 w-3.5" />
                  {testTeamsMutation.isPending ? 'Sending…' : 'Send Test Card'}
                </Button>
              </div>
            </form>
          </CardContent>
        </Card>

        {/* Azure DevOps Work Items */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <Ticket className="h-4 w-4 text-primary" />
              Azure DevOps Work Items
            </CardTitle>
            <CardDescription>
              Create tickets manually from Findings or auto-create work items for Critical/KEV/high
              EPSS vulnerabilities.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <form
              className="space-y-4"
              onSubmit={(e) => {
                e.preventDefault()
                saveAzdoMutation.mutate()
              }}
            >
              <label className="flex cursor-pointer items-center gap-2 text-sm font-medium">
                <input
                  type="checkbox"
                  checked={azdoEnabled}
                  onChange={(e) => setAzdoEnabled(e.target.checked)}
                  className="h-4 w-4 rounded border-input"
                />
                Enable Azure DevOps integration for this scope
              </label>

              <div className="grid gap-3 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <label htmlFor="azdo-org" className="text-sm font-medium">
                    Organization URL *
                  </label>
                  <Input
                    id="azdo-org"
                    type="url"
                    required
                    value={azdoOrgUrl}
                    onChange={(e) => setAzdoOrgUrl(e.target.value)}
                    placeholder="https://dev.azure.com/myorg"
                  />
                </div>

                <div className="space-y-1.5">
                  <label htmlFor="azdo-project" className="text-sm font-medium">
                    Azure Project *
                  </label>
                  <Input
                    id="azdo-project"
                    required
                    value={azdoProject}
                    onChange={(e) => setAzdoProject(e.target.value)}
                    placeholder="Security"
                  />
                </div>
              </div>

              <div className="grid gap-3 sm:grid-cols-3">
                <div className="space-y-1.5">
                  <label htmlFor="azdo-type" className="text-sm font-medium">
                    Work Item Type
                  </label>
                  <Select
                    id="azdo-type"
                    value={azdoWorkItemType}
                    onChange={(e) => setAzdoWorkItemType(e.target.value)}
                  >
                    <option value="Bug">Bug</option>
                    <option value="Task">Task</option>
                    <option value="User Story">User Story</option>
                    <option value="Issue">Issue</option>
                  </Select>
                </div>

                <div className="space-y-1.5">
                  <label htmlFor="azdo-area" className="text-sm font-medium">
                    Area Path
                  </label>
                  <Input
                    id="azdo-area"
                    value={azdoAreaPath}
                    onChange={(e) => setAzdoAreaPath(e.target.value)}
                    placeholder="Optional"
                  />
                </div>

                <div className="space-y-1.5">
                  <label htmlFor="azdo-iter" className="text-sm font-medium">
                    Iteration Path
                  </label>
                  <Input
                    id="azdo-iter"
                    value={azdoIterationPath}
                    onChange={(e) => setAzdoIterationPath(e.target.value)}
                    placeholder="Optional"
                  />
                </div>
              </div>

              <div className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <label htmlFor="azdo-pat" className="text-sm font-medium">
                    Personal Access Token (PAT)
                  </label>
                  {azdoHasPat && (
                    <Badge
                      variant="outline"
                      className="gap-1 border-emerald-200 bg-emerald-50 text-emerald-700"
                    >
                      <CheckCircle2 className="h-3 w-3" />
                      PAT Stored
                    </Badge>
                  )}
                </div>
                <Input
                  id="azdo-pat"
                  type="password"
                  value={azdoPat}
                  onChange={(e) => setAzdoPat(e.target.value)}
                  placeholder={
                    azdoHasPat ? 'Leave blank to keep existing PAT' : 'Paste Azure DevOps PAT'
                  }
                />
              </div>

              <div className="space-y-3 rounded-md border bg-muted/30 p-3 text-xs">
                <label className="flex cursor-pointer items-center gap-2 font-medium">
                  <input
                    type="checkbox"
                    checked={azdoAutoCreate}
                    onChange={(e) => setAzdoAutoCreate(e.target.checked)}
                    className="h-4 w-4 rounded border-input"
                  />
                  Auto-create Work Items from Outbox events
                </label>

                <div className="grid gap-2 sm:grid-cols-3">
                  <Select
                    aria-label="Auto-create minimum severity"
                    value={azdoMinSeverity}
                    onChange={(e) => setAzdoMinSeverity(e.target.value as FindingSeverity)}
                    className="h-8 text-xs"
                  >
                    <option value="Critical">Critical+</option>
                    <option value="High">High+</option>
                    <option value="Medium">Medium+</option>
                  </Select>

                  <Input
                    aria-label="Auto-create EPSS threshold"
                    type="number"
                    min="0"
                    max="1"
                    step="0.05"
                    value={azdoEpssThreshold}
                    onChange={(e) => setAzdoEpssThreshold(e.target.value)}
                    className="h-8 text-xs"
                  />

                  <label className="flex cursor-pointer items-center gap-1.5">
                    <input
                      type="checkbox"
                      checked={azdoOnKev}
                      onChange={(e) => setAzdoOnKev(e.target.checked)}
                      className="h-3.5 w-3.5 rounded border-input"
                    />
                    <span>CISA KEV</span>
                  </label>
                </div>
              </div>

              {azdoFeedback && (
                <div
                  className={
                    azdoFeedback.kind === 'ok'
                      ? 'rounded-md border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-800'
                      : 'rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive'
                  }
                >
                  {azdoFeedback.text}
                </div>
              )}

              <Button type="submit" disabled={saveAzdoMutation.isPending}>
                {saveAzdoMutation.isPending ? 'Saving…' : 'Save Azure DevOps Config'}
              </Button>
            </form>
          </CardContent>
        </Card>
      </div>

      {/* Active Scan & Outbox Operations */}
      <Card>
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <CardTitle className="text-base">Active Scanning & Outbox Operations</CardTitle>
            <CardDescription>
              Manually trigger an OSV/EPSS/KEV active scan cycle or flush pending Outbox
              notifications.
            </CardDescription>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button
              variant="secondary"
              disabled={runScanMutation.isPending}
              onClick={() => runScanMutation.mutate()}
            >
              <Play className="h-4 w-4" />
              {runScanMutation.isPending ? 'Scanning…' : 'Run Active Scan Now'}
            </Button>
            <Button
              variant="outline"
              disabled={dispatchOutboxMutation.isPending}
              onClick={() => dispatchOutboxMutation.mutate()}
            >
              <RefreshCw className="h-4 w-4" />
              {dispatchOutboxMutation.isPending ? 'Dispatching…' : 'Dispatch Outbox'}
            </Button>
          </div>
        </CardHeader>
        {opsFeedback && (
          <CardContent>
            <div
              className={
                opsFeedback.kind === 'ok'
                  ? 'rounded-md border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-800'
                  : 'rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive'
              }
            >
              {opsFeedback.text}
            </div>
          </CardContent>
        )}
      </Card>
    </div>
  )
}
