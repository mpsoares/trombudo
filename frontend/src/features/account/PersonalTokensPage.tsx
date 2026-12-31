import { useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Check, Copy, KeyRound, Plus, Trash2 } from 'lucide-react'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import {
  canRevokePersonalToken,
  countActivePersonalTokens,
  DEFAULT_PERSONAL_TOKEN_EXPIRY_DAYS,
  isAtPersonalTokenLimit,
  MAX_ACTIVE_PERSONAL_TOKENS,
  MAX_PERSONAL_TOKEN_EXPIRY_DAYS,
  MIN_PERSONAL_TOKEN_EXPIRY_DAYS,
  personalTokenBadgeVariant,
  validateCreatePersonalTokenInput,
} from '@/features/account/personal-token-utils'
import { FormError } from '@/features/auth/AuthLayout'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { formatDateTime } from '@/lib/format'

type PersonalToken = components['schemas']['UserPersonalTokenResponse']
type CreatedPersonalToken = components['schemas']['CreateUserPersonalTokenResponse']

const TOKENS_KEY = ['auth', 'tokens'] as const

export function PersonalTokensPage() {
  const auth = useAuth()
  const queryClient = useQueryClient()
  const [createOpen, setCreateOpen] = useState(false)
  const [createdToken, setCreatedToken] = useState<CreatedPersonalToken | null>(null)
  const [copied, setCopied] = useState(false)
  const [actionError, setActionError] = useState<string | null>(null)

  const tokensQuery = useQuery({
    queryKey: TOKENS_KEY,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/auth/tokens')
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load personal access tokens'))
      }
      return data
    },
    enabled: auth.canSignOut,
  })

  const revokeToken = useMutation({
    mutationFn: async (tokenId: string) => {
      const { error, response } = await apiClient.DELETE('/api/v1/auth/tokens/{tokenId}', {
        params: { path: { tokenId } },
      })
      if (!response.ok) {
        throw new Error(extractErrorMessage(error, 'Failed to revoke personal access token'))
      }
    },
    onSuccess: () => {
      setActionError(null)
      void queryClient.invalidateQueries({ queryKey: TOKENS_KEY })
    },
    onError: (e: Error) => setActionError(e.message),
  })

  if (!auth.canSignOut) {
    return (
      <Card>
        <CardHeader>
          <CardTitle>Personal access tokens</CardTitle>
          <CardDescription>
            Personal access tokens are only available when signed in with a local portal account.
          </CardDescription>
        </CardHeader>
      </Card>
    )
  }

  const tokens: PersonalToken[] = tokensQuery.data ?? []
  const activeCount = countActivePersonalTokens(tokens)
  const atLimit = isAtPersonalTokenLimit(tokens)

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader className="flex-row items-start justify-between gap-4 space-y-0">
          <div className="space-y-1.5">
            <CardTitle className="flex items-center gap-2">
              <KeyRound className="h-4 w-4 text-muted-foreground" />
              Personal access tokens
            </CardTitle>
            <CardDescription>
              Use personal access tokens (<code className="font-mono text-xs">tromba_pat_…</code>) with the Tromba CLI for
              identity and AI Fix endpoints only. Tokens cannot access other portal routes or manage tokens. You may hold up
              to {MAX_ACTIVE_PERSONAL_TOKENS} active tokens ({activeCount}/{MAX_ACTIVE_PERSONAL_TOKENS} active).
            </CardDescription>
          </div>
          <Button
            onClick={() => {
              setActionError(null)
              setCreateOpen(true)
            }}
            disabled={atLimit}
            title={atLimit ? `Revoke an active token before creating another (max ${MAX_ACTIVE_PERSONAL_TOKENS}).` : undefined}
          >
            <Plus className="h-4 w-4" />
            New token
          </Button>
        </CardHeader>
        <CardContent className="space-y-3">
          <FormError message={actionError ?? (tokensQuery.isError ? (tokensQuery.error as Error).message : null)} />
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Name</TableHead>
                <TableHead>Prefix</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Created</TableHead>
                <TableHead>Expires</TableHead>
                <TableHead>Last used</TableHead>
                <TableHead className="text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {tokensQuery.isPending && (
                <TableRow>
                  <TableCell colSpan={7} className="text-muted-foreground">
                    Loading…
                  </TableCell>
                </TableRow>
              )}
              {!tokensQuery.isPending && tokens.length === 0 && (
                <TableRow>
                  <TableCell colSpan={7} className="text-muted-foreground">
                    No personal access tokens yet. Create one to authenticate local CLI AI Fix runs via{' '}
                    <code className="font-mono text-xs">TROMBA_USER_TOKEN</code>.
                  </TableCell>
                </TableRow>
              )}
              {tokens.map((token) => (
                <TableRow key={token.id}>
                  <TableCell className="font-medium">{token.name}</TableCell>
                  <TableCell>
                    <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">{token.tokenPrefix}…</code>
                  </TableCell>
                  <TableCell>
                    <Badge variant={personalTokenBadgeVariant(token.status)}>{token.status}</Badge>
                  </TableCell>
                  <TableCell className="text-xs text-muted-foreground">{formatDateTime(token.createdAtUtc)}</TableCell>
                  <TableCell className="text-xs text-muted-foreground">{formatDateTime(token.expiresAtUtc)}</TableCell>
                  <TableCell className="text-xs text-muted-foreground">
                    {token.lastUsedAtUtc ? formatDateTime(token.lastUsedAtUtc) : 'Never'}
                  </TableCell>
                  <TableCell className="text-right">
                    {canRevokePersonalToken(token) ? (
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={revokeToken.isPending}
                        onClick={() => revokeToken.mutate(token.id)}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                        Revoke
                      </Button>
                    ) : (
                      <span className="text-xs text-muted-foreground">
                        {token.revokedAtUtc ? `Revoked ${formatDateTime(token.revokedAtUtc)}` : 'Revoked'}
                      </span>
                    )}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      <CreatePersonalTokenDialog
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        onCreated={(created) => {
          setCreateOpen(false)
          setCopied(false)
          setCreatedToken(created)
          void queryClient.invalidateQueries({ queryKey: TOKENS_KEY })
        }}
      />

      <Dialog
        open={createdToken !== null}
        onClose={() => {
          setCreatedToken(null)
          setCopied(false)
        }}
        title="Personal access token created"
        description="Copy this token now and store it in TROMBA_USER_TOKEN. It is shown only once and cannot be retrieved again."
      >
        {createdToken && (
          <div className="space-y-4">
            <div className="space-y-1.5">
              <p className="text-sm font-medium">{createdToken.name}</p>
              <div className="flex items-center gap-2">
                <code className="flex-1 select-all break-all rounded-md border bg-muted px-3 py-2 font-mono text-xs">
                  {createdToken.token}
                </code>
                <Button
                  type="button"
                  variant="outline"
                  size="icon"
                  aria-label="Copy personal access token"
                  onClick={() => {
                    void navigator.clipboard?.writeText(createdToken.token)
                    setCopied(true)
                  }}
                >
                  {copied ? <Check className="h-4 w-4 text-emerald-600" /> : <Copy className="h-4 w-4" />}
                </Button>
              </div>
              <p className="text-xs text-muted-foreground">
                Expires {formatDateTime(createdToken.expiresAtUtc)}. Fixed permission: CLI identity and AI Fix endpoints only.
              </p>
            </div>
            <Button
              className="w-full"
              onClick={() => {
                setCreatedToken(null)
                setCopied(false)
              }}
            >
              Done
            </Button>
          </div>
        )}
      </Dialog>
    </div>
  )
}

function CreatePersonalTokenDialog({
  open,
  onClose,
  onCreated,
}: {
  open: boolean
  onClose: () => void
  onCreated: (created: CreatedPersonalToken) => void
}) {
  const [name, setName] = useState('')
  const [expiresInDays, setExpiresInDays] = useState(String(DEFAULT_PERSONAL_TOKEN_EXPIRY_DAYS))
  const [error, setError] = useState<string | null>(null)

  const create = useMutation({
    mutationFn: async (input: { name: string; expiresInDays: number }) => {
      const { data, error: problem } = await apiClient.POST('/api/v1/auth/tokens', {
        body: input,
      })
      if (!data) {
        throw new Error(extractErrorMessage(problem, 'Failed to create personal access token'))
      }
      return data
    },
    onSuccess: (data) => {
      setName('')
      setExpiresInDays(String(DEFAULT_PERSONAL_TOKEN_EXPIRY_DAYS))
      setError(null)
      onCreated(data)
    },
    onError: (e: Error) => setError(e.message),
  })

  function onSubmit(event: FormEvent) {
    event.preventDefault()
    setError(null)
    const validated = validateCreatePersonalTokenInput(name, expiresInDays)
    if (!validated.ok) {
      setError(validated.error)
      return
    }
    create.mutate({ name: validated.name, expiresInDays: validated.expiresInDays })
  }

  return (
    <Dialog
      open={open}
      onClose={onClose}
      title="New personal access token"
      description="Tokens expire automatically and work only with CLI identity and AI Fix endpoints."
    >
      <form onSubmit={onSubmit} className="space-y-4" noValidate>
        <div className="space-y-1.5">
          <label htmlFor="pat-name" className="text-sm font-medium">
            Name
          </label>
          <Input
            id="pat-name"
            required
            maxLength={100}
            placeholder="e.g. Work laptop CLI"
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
        </div>
        <div className="space-y-1.5">
          <label htmlFor="pat-expiry" className="text-sm font-medium">
            Expires in (days)
          </label>
          <Input
            id="pat-expiry"
            type="number"
            min={MIN_PERSONAL_TOKEN_EXPIRY_DAYS}
            max={MAX_PERSONAL_TOKEN_EXPIRY_DAYS}
            value={expiresInDays}
            onChange={(e) => setExpiresInDays(e.target.value)}
          />
          <p className="text-xs text-muted-foreground">
            Required: {MIN_PERSONAL_TOKEN_EXPIRY_DAYS} to {MAX_PERSONAL_TOKEN_EXPIRY_DAYS} days (default{' '}
            {DEFAULT_PERSONAL_TOKEN_EXPIRY_DAYS}).
          </p>
        </div>
        <FormError message={error} />
        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" disabled={create.isPending || name.trim().length === 0}>
            {create.isPending ? 'Creating…' : 'Create token'}
          </Button>
        </div>
      </form>
    </Dialog>
  )
}
