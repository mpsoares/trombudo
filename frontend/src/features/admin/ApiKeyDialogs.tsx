import { useEffect, useState, type FormEvent } from 'react'
import { useMutation } from '@tanstack/react-query'
import { AlertTriangle, Check, Copy, Info, RefreshCw } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { DEFAULT_KEY_DAYS, KeyLifetimeSelect, keyExpiresAt } from '@/features/admin/ApiKeyExpiry'
import type { ApiKeyListItem, ApiKeySecretResponse } from '@/features/admin/api-key-utils'
import { FormError } from '@/features/auth/AuthLayout'
import { apiClient, extractErrorMessage } from '@/lib/api-client'

export function RotateApiKeyDialog({
  apiKey,
  onClose,
  onRotated,
}: {
  apiKey: ApiKeyListItem | null
  onClose: () => void
  onRotated: (rotated: ApiKeySecretResponse) => void
}) {
  const [lifetimeDays, setLifetimeDays] = useState(DEFAULT_KEY_DAYS)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    setLifetimeDays(DEFAULT_KEY_DAYS)
    setError(null)
  }, [apiKey?.id])

  const rotateMutation = useMutation({
    mutationFn: async (id: string) => {
      const { data, error: problem } = await apiClient.POST('/api/v1/api-keys/{id}/rotate', {
        params: { path: { id } },
        body: { expiresAt: keyExpiresAt(lifetimeDays) },
      })
      if (!data) {
        throw new Error(extractErrorMessage(problem, 'Failed to rotate API key'))
      }
      return data
    },
    onSuccess: (rotated) => {
      setError(null)
      onRotated(rotated)
    },
    onError: (err: Error) => setError(err.message),
  })

  function onSubmit(event: FormEvent) {
    event.preventDefault()
    if (!apiKey) return
    setError(null)
    rotateMutation.mutate(apiKey.id)
  }

  return (
    <Dialog
      open={apiKey !== null}
      onClose={() => {
        if (!rotateMutation.isPending) onClose()
      }}
      title="Rotate API key"
      description="Generate a new secret for this pipeline key in place."
    >
      {apiKey && (
        <form onSubmit={onSubmit} className="space-y-4" noValidate>
          <div className="space-y-1 rounded-md border bg-muted/40 p-3 text-xs">
            <div className="flex items-center justify-between gap-2">
              <span className="font-medium text-foreground">{apiKey.name}</span>
              <span className="text-muted-foreground">
                {apiKey.projectSlug ? `Project: ${apiKey.projectSlug}` : 'Global scope'}
              </span>
            </div>
            <div className="font-mono text-muted-foreground">
              Current prefix: {apiKey.keyPrefix}…
            </div>
          </div>

          {apiKey.isActive ? (
            <div
              role="alert"
              className="flex items-start gap-2.5 rounded-md border border-amber-300 bg-amber-50 p-3 text-xs text-amber-950"
            >
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-700" />
              <p className="leading-relaxed">
                Rotating replaces this key in place immediately. Pipelines using the current key (
                <code className="font-mono">{apiKey.keyPrefix}…</code>) will receive{' '}
                <code className="font-mono">401</code> until updated with the new secret.
              </p>
            </div>
          ) : (
            <div className="flex items-start gap-2.5 rounded-md border bg-muted/40 p-3 text-xs text-muted-foreground">
              <Info className="mt-0.5 h-4 w-4 shrink-0" />
              <p className="leading-relaxed">
                This key has expired. Rotating replaces its secret in place and reactivates it with
                the same name and scope.
              </p>
            </div>
          )}

          <div className="space-y-1.5">
            <label htmlFor="rotate-ak-expires" className="text-sm font-medium">
              New lifetime
            </label>
            <KeyLifetimeSelect
              id="rotate-ak-expires"
              value={lifetimeDays}
              onChange={setLifetimeDays}
            />
          </div>

          <FormError message={error} />

          <div className="flex justify-end gap-2">
            <Button
              type="button"
              variant="outline"
              disabled={rotateMutation.isPending}
              onClick={onClose}
            >
              Cancel
            </Button>
            <Button type="submit" disabled={rotateMutation.isPending}>
              <RefreshCw className="h-4 w-4" />
              {rotateMutation.isPending ? 'Rotating…' : 'Rotate API key'}
            </Button>
          </div>
        </form>
      )}
    </Dialog>
  )
}

export function ApiKeyRevealDialog({
  secret,
  mode,
  onClose,
}: {
  secret: ApiKeySecretResponse | null
  mode: 'created' | 'rotated'
  onClose: () => void
}) {
  const [copied, setCopied] = useState(false)

  useEffect(() => {
    setCopied(false)
  }, [secret?.rawKey])

  const copySecret = async (rawKey: string) => {
    await navigator.clipboard?.writeText(rawKey)
    setCopied(true)
    setTimeout(() => setCopied(false), 2000)
  }

  return (
    <Dialog
      open={secret !== null}
      onClose={onClose}
      title={mode === 'rotated' ? 'API key rotated' : 'API key created'}
      description={
        mode === 'rotated'
          ? 'The previous secret no longer works. Copy this new API key now and update your CI/CD secrets — it is shown only once and cannot be retrieved after you close this dialog.'
          : 'Copy this API key now. It is shown only once and cannot be retrieved after you close this dialog.'
      }
    >
      {secret && (
        <div className="space-y-4">
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-xs text-muted-foreground">
              <span className="font-medium text-foreground">{secret.name}</span>
              <span>{secret.projectSlug ? `Project: ${secret.projectSlug}` : 'Global scope'}</span>
            </div>
            <div className="flex items-center gap-2">
              <code className="flex-1 overflow-x-auto select-all rounded-md border bg-muted px-3 py-2 font-mono text-xs">
                {secret.rawKey}
              </code>
              <Button
                type="button"
                variant="outline"
                size="icon"
                aria-label="Copy API key"
                onClick={() => void copySecret(secret.rawKey)}
              >
                {copied ? <Check className="h-4 w-4" /> : <Copy className="h-4 w-4" />}
              </Button>
            </div>
          </div>
          <Button className="w-full" onClick={onClose}>
            Done
          </Button>
        </div>
      )}
    </Dialog>
  )
}
