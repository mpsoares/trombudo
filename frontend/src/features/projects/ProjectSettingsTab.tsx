import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Archive, Check, Copy, KeyRound, Pencil, Plus, RefreshCw, RotateCcw, Trash2 } from 'lucide-react'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { ApiKeyRevealDialog, RotateApiKeyDialog } from '@/features/admin/ApiKeyDialogs'
import { DEFAULT_KEY_DAYS, KeyExpiry, KeyLifetimeSelect, keyExpiresAt } from '@/features/admin/ApiKeyExpiry'
import {
  apiKeyStatusLabel,
  canRevokeApiKey,
  canRotateApiKey,
  type ApiKeyListItem,
  type ApiKeySecretResponse,
} from '@/features/admin/api-key-utils'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { formatDateTime } from '@/lib/format'
import { useRouter } from '@/lib/router'
import { ProjectAiGuidance } from './ProjectAiGuidance'
import { ProjectAiReviewSettings } from './ProjectAiReviewSettings'
import { ProjectBadgesCard } from './ProjectBadgesCard'
import { ProjectComponentsSettingsCard } from './ProjectComponentsSettingsCard'

type ProjectDetailResponse = components['schemas']['ProjectDetailResponse']

export function ProjectSettingsTab({
  project,
  onEditClick,
}: {
  project: ProjectDetailResponse
  onEditClick: () => void
}) {
  const auth = useAuth()
  const { navigate } = useRouter()
  const queryClient = useQueryClient()

  const [chosenTab, setSnippetTab] = useState<'vendor-file' | 'vendor-generate' | 'cli' | 'ado' | 'gha'>(
    project.origin === 'ThirdParty' ? 'vendor-file' : 'cli',
  )
  // The origin can change while this tab is open.
  const snippetTab = project.origin !== 'ThirdParty' && chosenTab.startsWith('vendor') ? 'cli' : chosenTab
  const [copiedKey, setCopiedKey] = useState<string | null>(null)
  const [lifetimeDays, setLifetimeDays] = useState(DEFAULT_KEY_DAYS)
  const [newKeyName, setNewKeyName] = useState('')
  const [createdRawKey, setCreatedRawKey] = useState<string | null>(null)
  const [rotatingKey, setRotatingKey] = useState<ApiKeyListItem | null>(null)
  const [rotatedSecret, setRotatedSecret] = useState<ApiKeySecretResponse | null>(null)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  const onboardingQuery = useQuery({
    queryKey: ['projects', project.id, 'onboarding'],
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/projects/{id}/onboarding', {
        params: { path: { id: project.id } },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load onboarding snippets'))
      }
      return data
    },
  })

  const apiKeysQuery = useQuery({
    queryKey: ['api-keys', project.id],
    enabled: auth.isAdmin,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/api-keys', {
        params: { query: { projectId: project.id } },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load API keys'))
      }
      return data
    },
  })

  const createKeyMutation = useMutation({
    mutationFn: async (scope: 'Full' | 'VendorIngest') => {
      const { data, error } = await apiClient.POST('/api/v1/api-keys', {
        body: {
          name: newKeyName.trim(),
          projectId: project.id,
          scope,
          expiresAt: keyExpiresAt(lifetimeDays),
        },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to create API key'))
      }
      return data
    },
    onSuccess: (created) => {
      setNewKeyName('')
      setLifetimeDays(DEFAULT_KEY_DAYS)
      setCreatedRawKey(created.rawKey)
      setErrorMsg(null)
      void queryClient.invalidateQueries({ queryKey: ['api-keys'] })
    },
    onError: (err) => setErrorMsg(err instanceof Error ? err.message : 'Failed to create API key'),
  })

  const revokeKeyMutation = useMutation({
    mutationFn: async (id: string) => {
      const { error } = await apiClient.POST('/api/v1/api-keys/{id}/revoke', {
        params: { path: { id } },
      })
      if (error) {
        throw new Error(extractErrorMessage(error, 'Failed to revoke API key'))
      }
    },
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['api-keys'] })
    },
    onError: (err) => setErrorMsg(err instanceof Error ? err.message : 'Failed to revoke API key'),
  })

  const archiveMutation = useMutation({
    mutationFn: async (archived: boolean) => {
      const { data, error } = await apiClient.POST('/api/v1/projects/{id}/archive', {
        params: { path: { id: project.id } },
        body: { archived },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to update archive state'))
      }
      return data
    },
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['projects'] })
    },
    onError: (err) => setErrorMsg(err instanceof Error ? err.message : 'Failed to archive project'),
  })

  const deleteMutation = useMutation({
    mutationFn: async () => {
      const { error } = await apiClient.DELETE('/api/v1/projects/{id}', {
        params: { path: { id: project.id } },
      })
      if (error) {
        throw new Error(extractErrorMessage(error, 'Failed to delete project'))
      }
    },
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['projects'] })
      navigate('/projects')
    },
    onError: (err) => setErrorMsg(err instanceof Error ? err.message : 'Failed to delete project'),
  })

  const copyText = async (key: string, text: string) => {
    await navigator.clipboard.writeText(text)
    setCopiedKey(key)
    setTimeout(() => setCopiedKey(null), 2000)
  }

  const onboarding = onboardingQuery.data
  const activeSnippet =
    {
      'vendor-file': onboarding?.vendorPush?.file,
      'vendor-generate': onboarding?.vendorPush?.generate,
      cli: onboarding?.cliCommand,
      ado: onboarding?.azurePipelinesYaml,
      gha: onboarding?.gitHubActionsYaml,
    }[snippetTab] ?? ''

  return (
    <div className="space-y-6">
      {errorMsg && (
        <div className="rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive">
          {errorMsg}
        </div>
      )}

      {/* Monorepo Components & Non-Production SLA Setting */}
      <ProjectComponentsSettingsCard project={project} />
      {auth.isAdmin && <ProjectAiReviewSettings key={project.id} projectId={project.id} />}
      {auth.canTriageAiReviews && <ProjectAiGuidance key={'guidance-' + project.id} projectId={project.id} />}

      {/* CI Onboarding Snippets */}
      <Card data-tour="project.onboarding">
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <CardTitle className="text-base">CI & CLI Onboarding</CardTitle>
            <CardDescription>
              Ready-to-paste commands configured for <code className="font-mono">{project.slug}</code>{' '}
              (default branch <code className="font-mono">{project.defaultBranch}</code>).
            </CardDescription>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {project.origin === 'ThirdParty' && (
              <>
                <Button
                  size="sm"
                  variant={snippetTab === 'vendor-file' ? 'default' : 'outline'}
                  onClick={() => setSnippetTab('vendor-file')}
                >
                  Vendor: send a file
                </Button>
                <Button
                  size="sm"
                  variant={snippetTab === 'vendor-generate' ? 'default' : 'outline'}
                  onClick={() => setSnippetTab('vendor-generate')}
                >
                  Vendor: make and send
                </Button>
              </>
            )}
            <Button
              size="sm"
              variant={snippetTab === 'cli' ? 'default' : 'outline'}
              onClick={() => setSnippetTab('cli')}
            >
              Tromba CLI
            </Button>
            <Button
              size="sm"
              variant={snippetTab === 'ado' ? 'default' : 'outline'}
              onClick={() => setSnippetTab('ado')}
            >
              Azure Pipelines
            </Button>
            <Button
              size="sm"
              variant={snippetTab === 'gha' ? 'default' : 'outline'}
              onClick={() => setSnippetTab('gha')}
            >
              GitHub Actions
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          <div className="relative">
            <pre className="overflow-x-auto rounded-md border bg-muted/40 p-4 pr-24 font-mono text-xs leading-relaxed">
              {onboardingQuery.isPending ? 'Loading snippet…' : activeSnippet}
            </pre>
            <Button
              size="sm"
              variant="secondary"
              className="absolute right-2.5 top-2.5"
              onClick={() => void copyText('snippet', activeSnippet)}
            >
              {copiedKey === 'snippet' ? (
                <>
                  <Check className="h-3.5 w-3.5" /> Copied
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" /> Copy
                </>
              )}
            </Button>
          </div>
          {snippetTab.startsWith('vendor') && (
            <p className="mt-2 text-xs text-muted-foreground">
              Give the vendor this command and a vendor push key. The CLI reads the key from{' '}
              <code className="font-mono">TROMBA_API_KEY</code>. Making an SBOM works for NuGet and npm; for other
              ecosystems the vendor sends a file from their own tool.
            </p>
          )}
        </CardContent>
      </Card>

      {/* Project-Scoped API Keys (Admin) */}
      {auth.isAdmin && (
        <Card data-tour="project.keys">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <KeyRound className="h-4 w-4 text-primary" />
              Project-Scoped API Keys
            </CardTitle>
            <CardDescription>
              Mint pipeline keys restricted strictly to uploading scans and syncing policy for{' '}
              <code className="font-mono">{project.slug}</code>.
              {project.origin === 'ThirdParty' &&
                ' A vendor push key can only send SBOMs for this project. Give a vendor no other kind.'}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <form
              className="flex flex-wrap gap-2"
              onSubmit={(e) => {
                e.preventDefault()
                if (!newKeyName.trim()) return
                createKeyMutation.mutate('Full')
              }}
            >
              <Input
                value={newKeyName}
                onChange={(e) => setNewKeyName(e.target.value)}
                placeholder="Key name (e.g., azure-pipelines-prod)"
                className="max-w-sm"
              />
              <KeyLifetimeSelect id="project-key-lifetime" className="w-48" value={lifetimeDays} onChange={setLifetimeDays} />
              <Button type="submit" disabled={createKeyMutation.isPending || !newKeyName.trim()}>
                <Plus className="h-4 w-4" />
                Mint API Key
              </Button>
              {project.origin === 'ThirdParty' && (
                <Button
                  type="button"
                  variant="outline"
                  disabled={createKeyMutation.isPending || !newKeyName.trim()}
                  onClick={() => createKeyMutation.mutate('VendorIngest')}
                >
                  <KeyRound className="h-4 w-4" />
                  Mint Vendor Push Key
                </Button>
              )}
            </form>

            {createdRawKey && (
              <div className="space-y-2 rounded-md border border-amber-300 bg-amber-50 p-3 text-xs text-amber-950">
                <p className="font-semibold">
                  Copy this API key now — it will never be displayed again:
                </p>
                <div className="flex items-center gap-2">
                  <code className="flex-1 overflow-x-auto rounded bg-white px-2.5 py-1.5 font-mono text-xs">
                    {createdRawKey}
                  </code>
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => void copyText('rawKey', createdRawKey)}
                  >
                    {copiedKey === 'rawKey' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                  </Button>
                </div>
              </div>
            )}

            {(apiKeysQuery.data ?? []).length === 0 ? (
              <p className="py-4 text-xs text-muted-foreground">
                No project-scoped API keys created yet (global API keys still work).
              </p>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Name</TableHead>
                    <TableHead>Prefix</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>Last Used</TableHead>
                    <TableHead>Expires</TableHead>
                    <TableHead className="text-right">Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {(apiKeysQuery.data ?? []).map((k) => (
                    <TableRow key={k.id}>
                      <TableCell className="text-xs font-medium">
                        {k.name}
                        {k.scope === 'VendorIngest' && (
                          <Badge variant="outline" className="ml-1.5">Vendor, SBOM only</Badge>
                        )}
                      </TableCell>
                      <TableCell className="font-mono text-xs">{k.keyPrefix}…</TableCell>
                      <TableCell>
                        {k.isActive ? (
                          <Badge
                            variant="outline"
                            className="border-emerald-200 bg-emerald-50 text-emerald-700"
                          >
                            Active
                          </Badge>
                        ) : (
                          <Badge variant="outline" className="text-muted-foreground">
                            {apiKeyStatusLabel(k)}
                          </Badge>
                        )}
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground">
                        {formatDateTime(k.lastUsedAt)}
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground">
                        <KeyExpiry expiresAt={k.expiresAt} isActive={k.isActive} />
                      </TableCell>
                      <TableCell className="text-right">
                        {(canRotateApiKey(k) || canRevokeApiKey(k)) && (
                          <div className="flex justify-end gap-2">
                            {canRotateApiKey(k) && (
                              <Button
                                size="sm"
                                variant="outline"
                                disabled={revokeKeyMutation.isPending}
                                onClick={() => setRotatingKey(k)}
                              >
                                <RefreshCw className="h-3.5 w-3.5" />
                                Rotate
                              </Button>
                            )}
                            {canRevokeApiKey(k) && (
                              <Button
                                size="sm"
                                variant="outline"
                                disabled={revokeKeyMutation.isPending}
                                onClick={() => {
                                  if (window.confirm(`Revoke API key "${k.name}" immediately?`)) {
                                    revokeKeyMutation.mutate(k.id)
                                  }
                                }}
                              >
                                Revoke
                              </Button>
                            )}
                          </div>
                        )}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </CardContent>

          <RotateApiKeyDialog
            apiKey={rotatingKey}
            onClose={() => setRotatingKey(null)}
            onRotated={(rotated) => {
              setRotatingKey(null)
              setCreatedRawKey(null)
              setErrorMsg(null)
              setRotatedSecret(rotated)
              void queryClient.invalidateQueries({ queryKey: ['api-keys'] })
            }}
          />

          <ApiKeyRevealDialog
            secret={rotatedSecret}
            mode="rotated"
            onClose={() => setRotatedSecret(null)}
          />
        </Card>
      )}

      {/* README Badges (Admin) */}
      {auth.isAdmin && <ProjectBadgesCard projectId={project.id} />}

      {/* Lifecycle Controls (Admin) */}
      {auth.isAdmin && (
        <Card data-tour="project.lifecycle" className="border-destructive/30">
          <CardHeader>
            <CardTitle className="text-base">Project Metadata & Lifecycle</CardTitle>
            <CardDescription>
              Edit project ownership/tier, archive inactive repositories, or permanently delete this
              project.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-wrap gap-2">
            <Button variant="secondary" onClick={onEditClick}>
              <Pencil className="h-4 w-4" />
              Edit Metadata
            </Button>
            <Button
              variant="outline"
              disabled={archiveMutation.isPending}
              onClick={() => archiveMutation.mutate(!project.isArchived)}
            >
              {project.isArchived ? (
                <>
                  <RotateCcw className="h-4 w-4" /> Restore Project
                </>
              ) : (
                <>
                  <Archive className="h-4 w-4" /> Archive Project
                </>
              )}
            </Button>
            <Button
              variant="destructive"
              disabled={deleteMutation.isPending}
              onClick={() => {
                if (
                  window.confirm(
                    `Permanently delete project "${project.name}" (${project.slug}) and all of its scans, SBOM dependencies, and findings?`,
                  )
                ) {
                  deleteMutation.mutate()
                }
              }}
            >
              <Trash2 className="h-4 w-4" />
              Delete Project
            </Button>
          </CardContent>
        </Card>
      )}
    </div>
  )
}
