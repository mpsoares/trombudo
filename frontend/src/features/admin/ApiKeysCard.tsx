import { useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Check, Copy, KeyRound, Plus } from 'lucide-react'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { DEFAULT_KEY_DAYS, KeyExpiry, KeyLifetimeSelect, keyExpiresAt } from '@/features/admin/ApiKeyExpiry'
import { FormError } from '@/features/auth/AuthLayout'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { formatDateTime } from '@/lib/format'
import { Link } from '@/lib/router'

type CreatedApiKey = components['schemas']['CreateApiKeyResponse']

/** Scope select value for a key without a project. */
const GLOBAL = 'global'

const API_KEYS_KEY = ['api-keys', 'all'] as const

export function ApiKeysCard() {
  const auth = useAuth()
  const queryClient = useQueryClient()

  const [scopeFilter, setScopeFilter] = useState<'all' | 'global' | 'project'>('all')
  const [createOpen, setCreateOpen] = useState(false)
  const [revealed, setRevealed] = useState<CreatedApiKey | null>(null)
  const [copied, setCopied] = useState(false)
  const [actionError, setActionError] = useState<string | null>(null)

  const keysQuery = useQuery({
    queryKey: API_KEYS_KEY,
    enabled: auth.isAdmin,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/api-keys')
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load API keys'))
      }
      return data
    },
  })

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

  const revokeMutation = useMutation({
    mutationFn: async (id: string) => {
      const { error } = await apiClient.POST('/api/v1/api-keys/{id}/revoke', {
        params: { path: { id } },
      })
      if (error) {
        throw new Error(extractErrorMessage(error, 'Failed to revoke API key'))
      }
    },
    onSuccess: () => {
      setActionError(null)
      void queryClient.invalidateQueries({ queryKey: ['api-keys'] })
    },
    onError: (err: Error) => setActionError(err.message),
  })

  const allKeys = keysQuery.data ?? []
  const filteredKeys = allKeys.filter((k) => {
    if (scopeFilter === 'global') return k.projectId === null
    if (scopeFilter === 'project') return k.projectId !== null
    return true
  })

  const copySecret = async (rawKey: string) => {
    await navigator.clipboard?.writeText(rawKey)
    setCopied(true)
    setTimeout(() => setCopied(false), 2000)
  }

  return (
    <Card data-tour="admin.keys">
      <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="space-y-1.5">
          <CardTitle className="flex items-center gap-2 text-base">
            <KeyRound className="h-4 w-4 text-primary" />
            Pipeline API Keys
          </CardTitle>
          <CardDescription>
            Manage global and project-scoped <code className="font-mono">X-Api-Key</code> credentials
            for CI/CD scan uploads and policy sync. Keys are hashed at rest; the raw secret is shown once at creation.
          </CardDescription>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Select
            aria-label="Filter API keys by scope"
            value={scopeFilter}
            onChange={(e) => setScopeFilter(e.target.value as 'all' | 'global' | 'project')}
            className="h-9 w-40 text-xs"
          >
            <option value="all">All scopes ({allKeys.length})</option>
            <option value="global">Global only</option>
            <option value="project">Project-scoped</option>
          </Select>
          <Button size="sm" onClick={() => setCreateOpen(true)}>
            <Plus className="h-4 w-4" />
            New API key
          </Button>
        </div>
      </CardHeader>

      <CardContent className="space-y-3">
        <FormError message={actionError ?? (keysQuery.isError ? (keysQuery.error as Error).message : null)} />

        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Name</TableHead>
              <TableHead>Prefix</TableHead>
              <TableHead>Scope</TableHead>
              <TableHead>Status</TableHead>
              <TableHead>Last Used</TableHead>
              <TableHead>Expires</TableHead>
              <TableHead>Created</TableHead>
              <TableHead className="text-right">Actions</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {keysQuery.isPending && (
              <TableRow>
                <TableCell colSpan={8} className="text-muted-foreground">
                  Loading API keys…
                </TableCell>
              </TableRow>
            )}
            {!keysQuery.isPending && filteredKeys.length === 0 && (
              <TableRow>
                <TableCell colSpan={8} className="text-muted-foreground">
                  No API keys match the selected scope.
                </TableCell>
              </TableRow>
            )}
            {filteredKeys.map((k) => {
              const statusLabel = k.isActive ? 'Active' : k.revokedAt ? 'Revoked' : 'Expired'
              return (
                <TableRow key={k.id}>
                  <TableCell>
                    <div className="text-xs font-medium">{k.name}</div>
                    <div className="text-[11px] text-muted-foreground">by {k.createdBy}</div>
                  </TableCell>
                  <TableCell className="font-mono text-xs">{k.keyPrefix}…</TableCell>
                  <TableCell className="text-xs">
                    {k.projectId ? (
                      <Link
                        to={`/projects/${k.projectId}`}
                        className="font-mono text-primary hover:underline"
                      >
                        {k.projectSlug ?? k.projectId}
                      </Link>
                    ) : (
                      <Badge variant="secondary">Global</Badge>
                    )}
                  </TableCell>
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
                        {statusLabel}
                      </Badge>
                    )}
                  </TableCell>
                  <TableCell className="text-xs text-muted-foreground">
                    {formatDateTime(k.lastUsedAt)}
                  </TableCell>
                  <TableCell className="text-xs text-muted-foreground">
                    <KeyExpiry expiresAt={k.expiresAt} isActive={k.isActive} />
                  </TableCell>
                  <TableCell className="text-xs text-muted-foreground">
                    {formatDateTime(k.createdAt)}
                  </TableCell>
                  <TableCell className="text-right">
                    {k.isActive && (
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={revokeMutation.isPending}
                        onClick={() => {
                          if (window.confirm(`Revoke API key "${k.name}" immediately? Pipelines using it will receive 401.`)) {
                            revokeMutation.mutate(k.id)
                          }
                        }}
                      >
                        Revoke
                      </Button>
                    )}
                  </TableCell>
                </TableRow>
              )
            })}
          </TableBody>
        </Table>
      </CardContent>

      <CreateApiKeyDialog
        open={createOpen}
        projects={projectsQuery.data ?? []}
        onClose={() => setCreateOpen(false)}
        onCreated={(created) => {
          setCreateOpen(false)
          setCopied(false)
          setRevealed(created)
          void queryClient.invalidateQueries({ queryKey: ['api-keys'] })
        }}
      />

      <Dialog
        open={revealed !== null}
        onClose={() => setRevealed(null)}
        title="API key created"
        description="Copy this API key now. It is shown only once and cannot be retrieved after you close this dialog."
      >
        {revealed && (
          <div className="space-y-4">
            <div className="space-y-1.5">
              <div className="flex items-center justify-between text-xs text-muted-foreground">
                <span className="font-medium text-foreground">{revealed.name}</span>
                <span>{revealed.projectSlug ? `Project: ${revealed.projectSlug}` : 'Global scope'}</span>
              </div>
              <div className="flex items-center gap-2">
                <code className="flex-1 overflow-x-auto select-all rounded-md border bg-muted px-3 py-2 font-mono text-xs">
                  {revealed.rawKey}
                </code>
                <Button
                  type="button"
                  variant="outline"
                  size="icon"
                  aria-label="Copy API key"
                  onClick={() => void copySecret(revealed.rawKey)}
                >
                  {copied ? <Check className="h-4 w-4" /> : <Copy className="h-4 w-4" />}
                </Button>
              </div>
            </div>
            <Button className="w-full" onClick={() => setRevealed(null)}>
              Done
            </Button>
          </div>
        )}
      </Dialog>
    </Card>
  )
}

function CreateApiKeyDialog({
  open,
  projects,
  onClose,
  onCreated,
}: {
  open: boolean
  projects: components['schemas']['ProjectListItem'][]
  onClose: () => void
  onCreated: (created: CreatedApiKey) => void
}) {
  const [name, setName] = useState('')
  /** A project id, GLOBAL, or empty until the person chooses. */
  const [scope, setScope] = useState('')
  const [lifetimeDays, setLifetimeDays] = useState(DEFAULT_KEY_DAYS)
  const [error, setError] = useState<string | null>(null)

  const createMutation = useMutation({
    mutationFn: async () => {
      const { data, error: problem } = await apiClient.POST('/api/v1/api-keys', {
        body: {
          name: name.trim(),
          projectId: scope === GLOBAL ? null : scope,
          expiresAt: keyExpiresAt(lifetimeDays),
        },
      })
      if (!data) {
        throw new Error(extractErrorMessage(problem, 'Failed to create API key'))
      }
      return data
    },
    onSuccess: (created) => {
      setName('')
      setScope('')
      setLifetimeDays(DEFAULT_KEY_DAYS)
      setError(null)
      onCreated(created)
    },
    onError: (err: Error) => setError(err.message),
  })

  function onSubmit(event: FormEvent) {
    event.preventDefault()
    setError(null)
    if (!name.trim()) {
      setError('Key name is required.')
      return
    }
    if (!scope) {
      setError('Choose the project this key may upload to.')
      return
    }
    createMutation.mutate()
  }

  return (
    <Dialog
      open={open}
      onClose={onClose}
      title="New API key"
      description="Create a pipeline credential for one project."
    >
      <form onSubmit={onSubmit} className="space-y-4" noValidate>
        <div className="space-y-1.5">
          <label htmlFor="ak-name" className="text-sm font-medium">
            Name *
          </label>
          <Input
            id="ak-name"
            required
            maxLength={150}
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="e.g., azure-pipelines-prod"
          />
        </div>

        <div className="space-y-1.5">
          <label htmlFor="ak-scope" className="text-sm font-medium">
            Scope *
          </label>
          <Select id="ak-scope" required value={scope} onChange={(e) => setScope(e.target.value)}>
            <option value="" disabled>
              Choose a project…
            </option>
            {projects.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name} ({p.slug})
              </option>
            ))}
            <option value={GLOBAL}>Global (all projects)</option>
          </Select>
          {scope === GLOBAL && (
            <p className="text-xs text-amber-800">
              A global key can upload scans for every project and create new ones. Use it only where one pipeline serves many projects.
            </p>
          )}
        </div>

        <div className="space-y-1.5">
          <label htmlFor="ak-expires" className="text-sm font-medium">
            Lifetime
          </label>
          <KeyLifetimeSelect id="ak-expires" value={lifetimeDays} onChange={setLifetimeDays} />
        </div>

        <FormError message={error} />

        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" disabled={createMutation.isPending || !name.trim()}>
            {createMutation.isPending ? 'Creating…' : 'Create API key'}
          </Button>
        </div>
      </form>
    </Dialog>
  )
}
