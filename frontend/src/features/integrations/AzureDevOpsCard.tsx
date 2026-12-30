import { ProjectLookupError, ProjectOptions, projectUnavailable, useProjectOptions } from '@/lib/use-project-options'
import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { CheckCircle2, Ticket } from 'lucide-react'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { toNumber } from '@/lib/format'
import { useIntegrationProvider } from './use-integration-provider'

type FindingSeverity = components['schemas']['FindingSeverity']

function isValidHttpsUrl(raw: string): boolean {
  try {
    const parsed = new URL(raw.trim())
    return parsed.protocol === 'https:' && !parsed.username && !parsed.password && !parsed.search && !parsed.hash
  } catch {
    return false
  }
}

export function AzureDevOpsCard() {
  const auth = useAuth()
  const provider = useIntegrationProvider()
  const queryClient = useQueryClient()

  const [selectedProjectId, setSelectedProjectId] = useState('')
  const [enabled, setEnabled] = useState(false)
  const [orgUrl, setOrgUrl] = useState('')
  const [azureProject, setAzureProject] = useState('')
  const [workItemType, setWorkItemType] = useState('Bug')
  const [areaPath, setAreaPath] = useState('')
  const [iterationPath, setIterationPath] = useState('')
  const [pat, setPat] = useState('')
  const [hasPat, setHasPat] = useState(false)
  const [prCommentPat, setPrCommentPat] = useState('')
  const [hasPrCommentPat, setHasPrCommentPat] = useState(false)
  const [clearPrCommentPat, setClearPrCommentPat] = useState(false)
  const [autoCreate, setAutoCreate] = useState(false)
  const [minSeverity, setMinSeverity] = useState<FindingSeverity>('Critical')
  const [onKev, setOnKev] = useState(true)
  const [epssThreshold, setEpssThreshold] = useState('0.7')
  const [feedback, setFeedback] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null)

  const projectsQuery = useProjectOptions(auth.isAdmin)

  const missingProject = projectUnavailable(projectsQuery, selectedProjectId)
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

  useEffect(() => {
    const scopeId = selectedProjectId || null
    const cfg = (azdoQuery.data ?? []).find((c) => (c.projectId ?? null) === scopeId)
    if (cfg) {
      setEnabled(cfg.enabled)
      setOrgUrl(cfg.organizationUrl)
      setAzureProject(cfg.azureProject)
      setWorkItemType(cfg.workItemType)
      setAreaPath(cfg.areaPath ?? '')
      setIterationPath(cfg.iterationPath ?? '')
      setHasPat(cfg.hasPersonalAccessToken)
      setPat('')
      setHasPrCommentPat(Boolean(cfg.hasPrCommentPat))
      setPrCommentPat('')
      setClearPrCommentPat(false)
      setAutoCreate(cfg.autoCreateEnabled)
      setMinSeverity(cfg.autoCreateMinSeverity)
      setOnKev(cfg.autoCreateOnKev)
      setEpssThreshold(String(toNumber(cfg.autoCreateEpssThreshold)))
    } else {
      setEnabled(false)
      setOrgUrl('')
      setAzureProject('')
      setWorkItemType('Bug')
      setAreaPath('')
      setIterationPath('')
      setHasPat(false)
      setPat('')
      setHasPrCommentPat(false)
      setPrCommentPat('')
      setClearPrCommentPat(false)
      setAutoCreate(false)
      setMinSeverity('Critical')
      setOnKev(true)
      setEpssThreshold('0.7')
    }
    setFeedback(null)
  }, [selectedProjectId, azdoQuery.data])

  const saveMutation = useMutation({
    mutationFn: async () => {
      const trimmedUrl = orgUrl.trim()
      if (!isValidHttpsUrl(trimmedUrl)) {
        throw new Error('Organization URL must use https:// without embedded credentials, query strings, or fragments.')
      }
      const { data, error } = await apiClient.PUT('/api/v1/integrations/azure-devops', {
        body: {
          projectId: selectedProjectId || null,
          enabled,
          organizationUrl: trimmedUrl,
          azureProject: azureProject.trim(),
          workItemType: workItemType.trim() || 'Bug',
          areaPath: areaPath.trim() || null,
          iterationPath: iterationPath.trim() || null,
          personalAccessToken: pat.trim() || null,
          prCommentPersonalAccessToken: clearPrCommentPat ? null : (prCommentPat.trim() || null),
          clearPrCommentPersonalAccessToken: clearPrCommentPat,
          autoCreateEnabled: autoCreate,
          autoCreateMinSeverity: minSeverity,
          autoCreateOnKev: onKev,
          autoCreateEpssThreshold: Number(epssThreshold),
        },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to save Azure DevOps settings'))
      }
      return data
    },
    onSuccess: (saved) => {
      setPat('')
      setHasPat(saved.hasPersonalAccessToken)
      setPrCommentPat('')
      setHasPrCommentPat(Boolean(saved.hasPrCommentPat))
      setClearPrCommentPat(false)
      setFeedback({ kind: 'ok', text: 'Azure DevOps settings saved.' })
      void queryClient.invalidateQueries({ queryKey: ['integrations'] })
      void queryClient.invalidateQueries({ queryKey: ['work-items'] })
    },
    onError: (err) => {
      setFeedback({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Failed to save Azure DevOps settings',
      })
    },
  })

  return (
    <Card data-tour="admin.azure-devops">
      <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="space-y-1">
          <CardTitle className="flex flex-wrap items-center gap-2 text-base">
            <Ticket className="h-4 w-4 text-primary" />
            Azure DevOps Work Items
            {provider.data && provider.data.provider !== 'AzureDevOps' && <Badge variant="outline">Not selected, nothing is sent</Badge>}
          </CardTitle>
          <CardDescription>
            Configure global defaults or per-project overrides for manual and automated work item creation.
            Organization URLs must use HTTPS; PATs are encrypted at rest and never returned.
          </CardDescription>
        </div>
        <Select
          aria-label="Azure DevOps configuration scope"
          value={selectedProjectId}
          onChange={(e) => setSelectedProjectId(e.target.value)}
          className="sm:w-72"
        >
          <option value="">Global Default (all projects)</option>
          <ProjectOptions query={projectsQuery} selected={selectedProjectId} />
        </Select>
      </CardHeader>
      <CardContent>
        <ProjectLookupError query={projectsQuery} />
        {azdoQuery.isError && (
          <div className="mb-4 rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive">
            {azdoQuery.error instanceof Error ? azdoQuery.error.message : 'Failed to load Azure DevOps settings'}
          </div>
        )}
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault()
            if (!missingProject) saveMutation.mutate()
          }}
        >
          <label className="flex cursor-pointer items-center gap-2 text-sm font-medium">
            <input
              type="checkbox"
              checked={enabled}
              onChange={(e) => setEnabled(e.target.checked)}
              className="h-4 w-4 rounded border-input"
            />
            Enable Azure DevOps integration for this scope
          </label>

          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <label htmlFor="azdo-org" className="text-sm font-medium">
                Organization URL (HTTPS only) *
              </label>
              <Input
                id="azdo-org"
                type="url"
                required
                value={orgUrl}
                onChange={(e) => setOrgUrl(e.target.value)}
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
                value={azureProject}
                onChange={(e) => setAzureProject(e.target.value)}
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
                value={workItemType}
                onChange={(e) => setWorkItemType(e.target.value)}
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
                value={areaPath}
                onChange={(e) => setAreaPath(e.target.value)}
                placeholder="Optional"
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="azdo-iter" className="text-sm font-medium">
                Iteration Path
              </label>
              <Input
                id="azdo-iter"
                value={iterationPath}
                onChange={(e) => setIterationPath(e.target.value)}
                placeholder="Optional"
              />
            </div>
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between">
              <label htmlFor="azdo-pat" className="text-sm font-medium">
                Personal Access Token (PAT)
              </label>
              {hasPat && (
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
              autoComplete="new-password"
              value={pat}
              onChange={(e) => setPat(e.target.value)}
              placeholder={hasPat ? 'Leave blank to keep existing PAT (write-only)' : 'Paste Azure DevOps PAT (write-only)'}
            />
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between">
              <label htmlFor="azdo-pr-pat" className="text-sm font-medium">
                PR Comment PAT (optional, Code Read &amp; write)
              </label>
              {hasPrCommentPat && (
                <Badge
                  variant="outline"
                  className="gap-1 border-emerald-200 bg-emerald-50 text-emerald-700"
                >
                  <CheckCircle2 className="h-3 w-3" />
                  PR PAT Stored
                </Badge>
              )}
            </div>
            <Input
              id="azdo-pr-pat"
              type="password"
              autoComplete="new-password"
              disabled={clearPrCommentPat}
              value={prCommentPat}
              onChange={(e) => setPrCommentPat(e.target.value)}
              placeholder={
                hasPrCommentPat
                  ? 'Leave blank to keep existing PR comment PAT (write-only)'
                  : 'Optional separate PAT for AI PR review comments (falls back to main PAT)'
              }
            />
            {hasPrCommentPat && (
              <label className="flex cursor-pointer items-center gap-2 text-xs text-muted-foreground">
                <input
                  type="checkbox"
                  checked={clearPrCommentPat}
                  onChange={(e) => {
                    setClearPrCommentPat(e.target.checked)
                    if (e.target.checked) setPrCommentPat('')
                  }}
                  className="h-3.5 w-3.5 rounded border-input"
                />
                Clear saved PR comment PAT (fall back to main PAT)
              </label>
            )}
          </div>

          <div className="space-y-3 rounded-md border bg-muted/30 p-3 text-xs">
            <label className="flex cursor-pointer items-center gap-2 font-medium">
              <input
                type="checkbox"
                checked={autoCreate}
                onChange={(e) => setAutoCreate(e.target.checked)}
                className="h-4 w-4 rounded border-input"
              />
              Auto-create Work Items from Outbox events
            </label>

            <div className="grid gap-2 sm:grid-cols-3">
              <Select
                aria-label="Auto-create minimum severity"
                value={minSeverity}
                onChange={(e) => setMinSeverity(e.target.value as FindingSeverity)}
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
                value={epssThreshold}
                onChange={(e) => setEpssThreshold(e.target.value)}
                className="h-8 text-xs"
              />

              <label className="flex cursor-pointer items-center gap-1.5">
                <input
                  type="checkbox"
                  checked={onKev}
                  onChange={(e) => setOnKev(e.target.checked)}
                  className="h-3.5 w-3.5 rounded border-input"
                />
                <span>CISA KEV</span>
              </label>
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

          <Button type="submit" disabled={missingProject || saveMutation.isPending}>
            {saveMutation.isPending ? 'Saving…' : 'Save Azure DevOps Config'}
          </Button>
        </form>
      </CardContent>
    </Card>
  )
}
