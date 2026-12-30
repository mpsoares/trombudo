import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { AlertTriangle, Eye, Pencil, Play, Plus, Trash2 } from 'lucide-react'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { formatDurationMs, formatJobInterval, jobStatusBadgeClass } from '@/features/admin/job-utils'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { formatDateTime, severityBadgeClass, toNumber } from '@/lib/format'
import { nvdNotice } from '@/lib/reference-links'
import { Link } from '@/lib/router'

type WatchlistRule = components['schemas']['WatchlistRuleResponse']
type FindingSeverity = components['schemas']['FindingSeverity']
type WatchlistSource = components['schemas']['WatchlistSource']

const SOURCE_LABELS: Record<WatchlistSource, string> = {
  Nvd: 'NVD',
  Euvd: 'EUVD',
  CisaKev: 'CISA KEV',
  EnisaKev: 'ENISA KEV',
}

interface RuleFormState {
  keyword: string
  vendor: string
  product: string
  versionScope: string
  minSeverity: Exclude<FindingSeverity, 'Unknown'>
  requireKev: boolean
  createWorkItem: boolean
  targetAreaPath: string
  targetTags: string
  isEnabled: boolean
}

const DEFAULT_FORM: RuleFormState = {
  keyword: '',
  vendor: '',
  product: '',
  versionScope: '',
  minSeverity: 'High',
  requireKev: false,
  createWorkItem: false,
  targetAreaPath: '',
  targetTags: '',
  isEnabled: true,
}

export function WatchlistRulesCard() {
  const auth = useAuth()
  const queryClient = useQueryClient()

  const [feedback, setFeedback] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null)
  const [modalOpen, setModalOpen] = useState(false)
  const [editingRule, setEditingRule] = useState<WatchlistRule | null>(null)
  const [form, setForm] = useState<RuleFormState>(DEFAULT_FORM)
  const [formError, setFormError] = useState<string | null>(null)

  const rulesQuery = useQuery({
    queryKey: ['watchlist', 'rules'],
    enabled: auth.isAdmin,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/watchlist-rules')
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load watchlist rules'))
      }
      return data
    },
  })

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

  const azdoQuery = useQuery({
    queryKey: ['integrations', 'azure-devops'],
    enabled: auth.isAdmin,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/integrations/azure-devops')
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load Azure DevOps integrations'))
      }
      return data
    },
  })

  const runWatchlistSync = useMutation({
    mutationFn: async () => {
      const { error } = await apiClient.POST('/api/v1/admin/jobs/{jobName}/run', {
        params: { path: { jobName: 'WatchlistSync' } },
      })
      if (error) {
        throw new Error(extractErrorMessage(error, 'Failed to queue WatchlistSync'))
      }
    },
    onSuccess: () => {
      setFeedback({ kind: 'ok', text: 'Manual WatchlistSync run queued.' })
      void queryClient.invalidateQueries({ queryKey: ['admin', 'jobs'] })
      void queryClient.invalidateQueries({ queryKey: ['admin', 'job-runs'] })
    },
    onError: (err: Error) => setFeedback({ kind: 'err', text: err.message }),
  })

  const saveRuleMutation = useMutation({
    mutationFn: async () => {
      if (editingRule) {
        const { data, error } = await apiClient.PUT('/api/v1/watchlist-rules/{id}', {
          params: { path: { id: editingRule.id } },
          body: {
            vendor: form.vendor.trim() || null,
            product: form.product.trim() || null,
            versionScope: form.versionScope.trim() || null,
            minSeverity: form.minSeverity,
            requireKev: form.requireKev,
            createWorkItem: form.createWorkItem,
            targetAreaPath: form.targetAreaPath.trim() || null,
            targetTags: form.targetTags.trim() || null,
            isEnabled: form.isEnabled,
          },
        })
        if (error || !data) {
          throw new Error(extractErrorMessage(error, 'Failed to update watchlist rule'))
        }
        return data
      }

      const { data, error } = await apiClient.POST('/api/v1/watchlist-rules', {
        body: {
          keyword: form.keyword.trim(),
          vendor: form.vendor.trim() || null,
          product: form.product.trim() || null,
          versionScope: form.versionScope.trim() || null,
          minSeverity: form.minSeverity,
          requireKev: form.requireKev,
          createWorkItem: form.createWorkItem,
          targetAreaPath: form.targetAreaPath.trim() || null,
          targetTags: form.targetTags.trim() || null,
          isEnabled: form.isEnabled,
        },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to create watchlist rule'))
      }
      return data
    },
    onSuccess: (saved) => {
      setModalOpen(false)
      setFormError(null)
      setFeedback({
        kind: 'ok',
        text: editingRule
          ? `Updated watchlist rule "${saved.keyword}".`
          : `Added watchlist rule "${saved.keyword}" and queued WatchlistSync.`,
      })
      void queryClient.invalidateQueries({ queryKey: ['watchlist', 'rules'] })
      void queryClient.invalidateQueries({ queryKey: ['admin', 'jobs'] })
    },
    onError: (err: Error) => setFormError(err.message),
  })

  const deleteRuleMutation = useMutation({
    mutationFn: async (rule: WatchlistRule) => {
      const { error } = await apiClient.DELETE('/api/v1/watchlist-rules/{id}', {
        params: { path: { id: rule.id } },
      })
      if (error) {
        throw new Error(extractErrorMessage(error, 'Failed to delete watchlist rule'))
      }
      return rule
    },
    onSuccess: (deleted) => {
      setFeedback({
        kind: 'ok',
        text: `Deleted watchlist rule "${deleted.keyword}". Existing advisories, notes and work items were kept.`,
      })
      void queryClient.invalidateQueries({ queryKey: ['watchlist', 'rules'] })
    },
    onError: (err: Error) => setFeedback({ kind: 'err', text: err.message }),
  })

  const rules = rulesQuery.data ?? []
  const enabledCount = rules.filter((r) => r.isEnabled).length
  const watchlistSync = jobsQuery.data?.jobs.find((j) => j.jobName === 'WatchlistSync')
  const hasEnabledGlobalAzdo = (azdoQuery.data ?? []).some((c) => c.projectId === null && c.enabled)

  function openAdd() {
    setEditingRule(null)
    setForm(DEFAULT_FORM)
    setFormError(null)
    setModalOpen(true)
  }

  function openEdit(rule: WatchlistRule) {
    setEditingRule(rule)
    setForm({
      keyword: rule.keyword,
      vendor: rule.vendor ?? '',
      product: rule.product ?? '',
      versionScope: rule.versionScope ?? '',
      minSeverity: rule.minSeverity === 'Unknown' ? 'High' : rule.minSeverity,
      requireKev: rule.requireKev,
      createWorkItem: rule.createWorkItem,
      targetAreaPath: rule.targetAreaPath ?? '',
      targetTags: rule.targetTags ?? '',
      isEnabled: rule.isEnabled,
    })
    setFormError(null)
    setModalOpen(true)
  }

  return (
    <Card data-tour="admin.watchlist-rules">
      <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="space-y-1">
          <CardTitle className="flex items-center gap-2 text-base">
            <Eye className="h-4 w-4 text-primary" />
            Watchlist rules (WatchlistSync)
          </CardTitle>
          <CardDescription>
            Monitor non-package products (e.g. Keycloak, Microsoft IIS, PostgreSQL) across NVD API 2.0, ENISA EUVD,
            and KEV lists. At most 50 rules can be enabled ({enabledCount} / 50 enabled).
          </CardDescription>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            size="sm"
            variant="secondary"
            disabled={runWatchlistSync.isPending || watchlistSync?.isRunning}
            onClick={() => runWatchlistSync.mutate()}
          >
            <Play className="h-3.5 w-3.5" />
            {runWatchlistSync.isPending
              ? 'Queueing…'
              : watchlistSync?.isRunning
                ? 'Running…'
                : 'Run WatchlistSync now'}
          </Button>
          <Button size="sm" onClick={openAdd}>
            <Plus className="h-3.5 w-3.5" />
            Add rule
          </Button>
        </div>
      </CardHeader>

      <CardContent className="space-y-4">
        {watchlistSync && (
          <div className="grid gap-3 rounded-md border bg-muted/20 p-4 text-xs sm:grid-cols-2 lg:grid-cols-4">
            <div className="space-y-1">
              <p className="text-muted-foreground">Schedule</p>
              <div className="flex items-center gap-1.5">
                <Badge variant={watchlistSync.enabled ? 'outline' : 'secondary'}>
                  {watchlistSync.enabled ? 'Enabled' : 'Disabled'}
                </Badge>
                <span className="font-medium">{formatJobInterval(watchlistSync.interval)}</span>
              </div>
            </div>
            <div className="space-y-1">
              <p className="text-muted-foreground">Last Status</p>
              <Badge
                variant="outline"
                className={jobStatusBadgeClass(watchlistSync.isRunning ? 'Running' : watchlistSync.lastStatus)}
              >
                {watchlistSync.isRunning ? 'Running' : watchlistSync.lastStatus ?? 'Never run'}
              </Badge>
            </div>
            <div className="space-y-1">
              <p className="text-muted-foreground">Last Run</p>
              <p className="font-medium">{formatDateTime(watchlistSync.lastRunAt)}</p>
            </div>
            <div className="space-y-1">
              <p className="text-muted-foreground">Last Duration</p>
              <p className="font-medium">{formatDurationMs(watchlistSync.lastDurationMs)}</p>
            </div>
            {watchlistSync.lastError && (
              <div className="rounded border border-destructive/30 bg-destructive/5 px-3 py-2 text-destructive sm:col-span-2 lg:col-span-4">
                Last error: {watchlistSync.lastError}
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

        {rulesQuery.isError && (
          <div role="alert" className="rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive">
            {rulesQuery.error.message}
            <Button className="ml-2" size="sm" variant="outline" disabled={rulesQuery.isFetching} onClick={() => void rulesQuery.refetch()}>
              Retry rules
            </Button>
          </div>
        )}

        {rulesQuery.isPending ? (
          <p className="text-xs text-muted-foreground">Loading watchlist rules…</p>
        ) : !rulesQuery.data ? null : rules.length === 0 ? (
          <p className="rounded-md border border-dashed p-4 text-xs text-muted-foreground">
            No watchlist rules yet. Add a product keyword to monitor NVD, ENISA EUVD and KEV advisories on{' '}
            <Link to="/watchlist" className="text-primary underline underline-offset-2">
              /watchlist
            </Link>
            .
          </p>
        ) : (
          <div className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Keyword</TableHead>
                  <TableHead>Criteria</TableHead>
                  <TableHead>Work item</TableHead>
                  <TableHead>Matches</TableHead>
                  <TableHead>Sources (last success / error)</TableHead>
                  <TableHead className="text-right">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {rules.map((rule) => (
                  <TableRow key={rule.id}>
                    <TableCell className="align-top">
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-mono text-xs font-semibold">{rule.keyword}</span>
                          <Badge variant={rule.isEnabled ? 'outline' : 'secondary'} className="text-[10px]">
                            {rule.isEnabled ? 'Enabled' : 'Disabled'}
                          </Badge>
                        </div>
                        {(rule.vendor || rule.product || rule.versionScope) && (
                          <div className="flex flex-wrap gap-1 text-[10px]">
                            {rule.vendor && (
                              <Badge variant="outline" className="font-mono text-[10px] font-normal">
                                vendor: {rule.vendor}
                              </Badge>
                            )}
                            {rule.product && (
                              <Badge variant="outline" className="font-mono text-[10px] font-normal">
                                product: {rule.product}
                              </Badge>
                            )}
                            {rule.versionScope && (
                              <Badge variant="secondary" className="font-mono text-[10px]">
                                version: {rule.versionScope}
                              </Badge>
                            )}
                          </div>
                        )}
                      </div>
                    </TableCell>
                    <TableCell className="align-top text-xs">
                      <div className="flex flex-wrap items-center gap-1">
                        <Badge variant="outline" className={severityBadgeClass(rule.minSeverity)}>
                          ≥ {rule.minSeverity}
                        </Badge>
                        {rule.requireKev && <Badge variant="destructive">Exploited only</Badge>}
                      </div>
                    </TableCell>
                    <TableCell className="align-top text-xs">
                      {rule.createWorkItem ? (
                        <div className="space-y-0.5">
                          <Badge variant="outline">Auto-create</Badge>
                          {rule.targetAreaPath && (
                            <p className="font-mono text-[11px] text-muted-foreground">{rule.targetAreaPath}</p>
                          )}
                          {rule.targetTags && (
                            <p className="text-[11px] text-muted-foreground">Tags: {rule.targetTags}</p>
                          )}
                        </div>
                      ) : (
                        <span className="text-muted-foreground">Manual only</span>
                      )}
                    </TableCell>
                    <TableCell className="align-top font-mono text-xs">
                      {toNumber(rule.advisoryCount)}
                    </TableCell>
                    <TableCell className="align-top">
                      <div className="grid gap-1 text-[11px] sm:grid-cols-2">
                        {rule.syncStates.map((st) => (
                          <div key={st.source} className="rounded border bg-muted/20 px-2 py-1">
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-medium">{SOURCE_LABELS[st.source]}</span>
                              <span className="text-muted-foreground">
                                {st.lastSucceededAt ? formatDateTime(st.lastSucceededAt) : 'Not checked'}
                              </span>
                            </div>
                            {st.lastError && (
                              <p className="mt-0.5 truncate text-destructive" title={st.lastError}>
                                Error: {st.lastError}
                              </p>
                            )}
                          </div>
                        ))}
                      </div>
                    </TableCell>
                    <TableCell className="align-top text-right">
                      <div className="flex justify-end gap-1">
                        <Button size="sm" variant="outline" onClick={() => openEdit(rule)}>
                          <Pencil className="h-3.5 w-3.5" />
                          Edit
                        </Button>
                        <Button
                          size="sm"
                          variant="ghost"
                          disabled={deleteRuleMutation.isPending}
                          onClick={() => {
                            if (
                              window.confirm(
                                `Delete watchlist rule "${rule.keyword}"? Existing advisories, notes and work items will be kept.`,
                              )
                            ) {
                              deleteRuleMutation.mutate(rule)
                            }
                          }}
                        >
                          <Trash2 className="h-3.5 w-3.5 text-destructive" />
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )}

        <p className="text-xs text-muted-foreground">
          Contains data from ENISA (EUVD). {nvdNotice}
        </p>
      </CardContent>

      {/* Add / Edit Rule Dialog */}
      <Dialog
        open={modalOpen}
        onClose={() => { if (!saveRuleMutation.isPending) setModalOpen(false) }}
        title={editingRule ? `Edit rule "${editingRule.keyword}"` : 'Add watchlist rule'}
        description="Matches whole words against product, vendor, title and summary from NVD, ENISA EUVD and KEV."
      >
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault()
            if (saveRuleMutation.isPending) return
            setFormError(null)
            saveRuleMutation.mutate()
          }}
        >
          <div className="rounded-md border border-amber-200 bg-amber-50/80 px-3 py-2 text-xs text-amber-950">
            Keywords are sent to NVD and ENISA (EUVD) to search for matching advisories, so those services can see
            which product names are queried. No company, project, or user name is sent.
          </div>

          <div className="space-y-1">
            <label htmlFor="watchlist-keyword" className="block text-xs font-medium">
              Keyword (3–100 characters)
            </label>
            <Input
              id="watchlist-keyword"
              value={form.keyword}
              disabled={editingRule !== null || saveRuleMutation.isPending}
              minLength={3}
              maxLength={100}
              required
              placeholder="e.g. keycloak, microsoft iis, postgresql"
              onChange={(e) => setForm((f) => ({ ...f, keyword: e.target.value }))}
            />
            {editingRule && (
              <p className="text-[11px] text-muted-foreground">
                Keywords cannot be changed. Delete this rule and add a new one for another keyword.
              </p>
            )}
          </div>

          <div className="space-y-3 rounded-md border p-3">
            <div className="space-y-0.5">
              <p className="text-xs font-medium">Optional local refinements</p>
              <p className="text-[11px] text-muted-foreground">
                Evaluated locally after fetching — never sent to NVD or ENISA. Out-of-scope versions are dropped;
                advisories without version data are kept as unconfirmed.
              </p>
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <div className="space-y-1">
                <label htmlFor="watchlist-vendor" className="block text-xs font-medium text-muted-foreground">
                  Vendor (optional, 2–100 chars)
                </label>
                <Input
                  id="watchlist-vendor"
                  disabled={saveRuleMutation.isPending}
                  value={form.vendor}
                  maxLength={100}
                  placeholder="e.g. postgresql, microsoft, red hat"
                  onChange={(e) => setForm((f) => ({ ...f, vendor: e.target.value }))}
                />
              </div>

              <div className="space-y-1">
                <label htmlFor="watchlist-product" className="block text-xs font-medium text-muted-foreground">
                  Product (optional, 2–100 chars)
                </label>
                <Input
                  id="watchlist-product"
                  disabled={saveRuleMutation.isPending}
                  value={form.product}
                  maxLength={100}
                  placeholder="e.g. postgresql, iis, keycloak"
                  onChange={(e) => setForm((f) => ({ ...f, product: e.target.value }))}
                />
              </div>
            </div>

            <div className="space-y-1">
              <label htmlFor="watchlist-version-scope" className="block text-xs font-medium text-muted-foreground">
                Version scope (optional)
              </label>
              <Input
                id="watchlist-version-scope"
                disabled={saveRuleMutation.isPending}
                value={form.versionScope}
                maxLength={100}
                placeholder="e.g. 16.x, 16.4.2, >=16.0, <17.0"
                onChange={(e) => setForm((f) => ({ ...f, versionScope: e.target.value }))}
              />
              <p className="text-[11px] text-muted-foreground">
                Accepted forms: branch wildcard (<code className="font-mono">16.x</code>,{' '}
                <code className="font-mono">16.4.x</code>), exact version (<code className="font-mono">16.4.2</code>),
                or bounds (<code className="font-mono">&gt;=16.0, &lt;17.0</code>).
              </p>
            </div>
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <label htmlFor="watchlist-min-severity" className="block text-xs font-medium">
                Minimum severity
              </label>
              <Select
                id="watchlist-min-severity"
                disabled={saveRuleMutation.isPending}
                value={form.minSeverity}
                onChange={(e) => setForm((f) => ({ ...f, minSeverity: e.target.value as Exclude<FindingSeverity, 'Unknown'> }))}
              >
                <option value="Critical">Critical</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
              </Select>
            </div>

            <div className="flex flex-col justify-end gap-2 pb-1 text-xs">
              <label className="flex cursor-pointer items-center gap-2">
                <input
                  type="checkbox"
                  disabled={saveRuleMutation.isPending}
                  checked={form.requireKev}
                  onChange={(e) => setForm((f) => ({ ...f, requireKev: e.target.checked }))}
                  className="h-4 w-4 rounded border-input"
                />
                <span>Only if exploited (KEV)</span>
              </label>
              <label className="flex cursor-pointer items-center gap-2">
                <input
                  type="checkbox"
                  disabled={saveRuleMutation.isPending}
                  checked={form.isEnabled}
                  onChange={(e) => setForm((f) => ({ ...f, isEnabled: e.target.checked }))}
                  className="h-4 w-4 rounded border-input"
                />
                <span>Enabled</span>
              </label>
            </div>
          </div>

          <div className="space-y-3 rounded-md border p-3">
            <label className="flex cursor-pointer items-center gap-2 text-xs font-medium">
              <input
                type="checkbox"
                disabled={saveRuleMutation.isPending}
                checked={form.createWorkItem}
                onChange={(e) => setForm((f) => ({ ...f, createWorkItem: e.target.checked }))}
                className="h-4 w-4 rounded border-input"
              />
              <span>Create an Azure DevOps work item on new matches</span>
            </label>

            {form.createWorkItem && !hasEnabledGlobalAzdo && (
              <div className="flex items-start gap-2 rounded-md border border-amber-300 bg-amber-50 p-2.5 text-xs text-amber-950">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-700" />
                <span>
                  No enabled <strong>global</strong> Azure DevOps integration is configured. Work item messages will go
                  to Outbox Dead Letters until you enable one in{' '}
                  <Link to="/admin/integrations" className="underline underline-offset-2">
                    Integrations &amp; System
                  </Link>
                  .
                </span>
              </div>
            )}

            <div className="grid gap-3 sm:grid-cols-2">
              <div className="space-y-1">
                <label htmlFor="watchlist-area-path" className="block text-xs font-medium text-muted-foreground">
                  Area path override (optional)
                </label>
                <Input
                  id="watchlist-area-path"
                  disabled={saveRuleMutation.isPending}
                  value={form.targetAreaPath}
                  maxLength={400}
                  placeholder="Project\\Platform"
                  onChange={(e) => setForm((f) => ({ ...f, targetAreaPath: e.target.value }))}
                />
              </div>

              <div className="space-y-1">
                <label htmlFor="watchlist-tags" className="block text-xs font-medium text-muted-foreground">
                  Extra tags (optional, comma or semicolon)
                </label>
                <Input
                  id="watchlist-tags"
                  disabled={saveRuleMutation.isPending}
                  value={form.targetTags}
                  maxLength={400}
                  placeholder="infra, platform-ops"
                  onChange={(e) => setForm((f) => ({ ...f, targetTags: e.target.value }))}
                />
              </div>
            </div>
          </div>

          {formError && (
            <p role="alert" className="text-xs text-destructive">
              {formError}
            </p>
          )}

          <div className="flex justify-end gap-2">
            <Button type="button" variant="outline" disabled={saveRuleMutation.isPending} onClick={() => setModalOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" disabled={saveRuleMutation.isPending}>
              {saveRuleMutation.isPending ? 'Saving…' : editingRule ? 'Save changes' : 'Add rule'}
            </Button>
          </div>
        </form>
      </Dialog>
    </Card>
  )
}
