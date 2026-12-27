import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { KeyRound } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { nvdNotice } from '@/lib/reference-links'

const feedsPath = '/api/v1/integrations/advisory-feeds'

export function AdvisoryFeedsCard() {
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState('')
  const status = useQuery({
    queryKey: ['integrations', 'advisory-feeds'],
    queryFn: async () => {
      const { data, error } = await apiClient.GET(feedsPath)
      if (!data) throw new Error(extractErrorMessage(error, 'Cannot read advisory feed status'))
      return data
    },
  })

  async function run(request: () => Promise<{ error?: unknown }>, success: string, failure: string, refresh = false) {
    setBusy(true)
    setMessage('')
    try {
      const { error } = await request()
      if (error) throw new Error(extractErrorMessage(error, failure))
      if (refresh) await status.refetch()
      setMessage(success)
    } catch (e) {
      setMessage(e instanceof Error ? e.message : failure)
    } finally {
      setBusy(false)
    }
  }

  const current = status.data
  return (
    <Card data-tour="admin.advisories">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <KeyRound className="size-4" /> Advisory feeds
        </CardTitle>
        <CardDescription>
          Global for all projects. The details drawer reads OSV and GitHub advisories. CVEs link to NVD.
          Scans take a severity from NVD when neither OSV nor GitHub has one.
          A saved credential is used first, then the one set on the server, then anonymous access.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-5">
        {status.isError && <p role="alert">{status.error.message}</p>}
        {current && (
          <>
            <Credential
              source="GitHub"
              kind="token"
              hasSaved={current.hasSavedToken}
              hasEnvironment={current.hasEnvironmentToken}
              busy={busy}
              onSave={(token) => run(() => apiClient.PUT(feedsPath, { body: { gitHubToken: token, clearSavedToken: false } }),
                'Token saved. Test the connection to verify access.', 'Could not change the token.', true)}
              onClear={() => run(() => apiClient.PUT(feedsPath, { body: { gitHubToken: null, clearSavedToken: true } }),
                'Saved token cleared.', 'Could not change the token.', true)}
              onTest={() => run(() => apiClient.POST(`${feedsPath}/test`),
                'GitHub advisory feed reachable.', 'Connection failed. Check the portal API.')}
            />
            <Credential
              source="NVD"
              kind="API key"
              hasSaved={current.hasSavedNvdKey}
              hasEnvironment={current.hasEnvironmentNvdKey}
              busy={busy}
              onSave={(key) => run(() => apiClient.PUT(`${feedsPath}/nvd`, { body: { apiKey: key, clearSavedKey: false } }),
                'Key saved. Test the connection to verify access.', 'Could not change the key.', true)}
              onClear={() => run(() => apiClient.PUT(`${feedsPath}/nvd`, { body: { apiKey: null, clearSavedKey: true } }),
                'Saved key cleared.', 'Could not change the key.', true)}
              onTest={() => run(() => apiClient.POST(`${feedsPath}/nvd/test`),
                'NVD reachable.', 'Connection failed. Check the portal API.')}
            >
              <p className="text-xs text-muted-foreground">
                Optional. A key helps when several portals share one internet address. It belongs to your company:{' '}
                <a className="underline" href="https://nvd.nist.gov/developers/request-an-api-key" target="_blank" rel="noreferrer">
                  request a key from NVD
                </a>.
              </p>
            </Credential>
          </>
        )}
        <p className="text-xs text-muted-foreground">{nvdNotice}</p>
        <p role="status" className="text-sm text-muted-foreground">{busy || status.isPending ? 'Checking…' : message}</p>
      </CardContent>
    </Card>
  )
}

// The value is write-only: it stays out of the query cache, and the input is cleared after submitting.
function Credential({ source, kind, hasSaved, hasEnvironment, busy, onSave, onClear, onTest, children }: {
  source: string
  kind: 'token' | 'API key'
  hasSaved: boolean
  hasEnvironment: boolean
  busy: boolean
  onSave: (value: string) => Promise<void>
  onClear: () => Promise<void>
  onTest: () => Promise<void>
  children?: React.ReactNode
}) {
  const short = kind === 'token' ? 'token' : 'key'
  return (
    <section className="space-y-3" aria-label={`${source} access`}>
      <p className="text-sm">{source} access · <strong>
        {hasSaved ? `Saved ${short}` : hasEnvironment ? `Environment ${short}` : 'Anonymous'}
      </strong></p>
      <form className="flex flex-wrap items-end gap-2" onSubmit={(event) => {
        event.preventDefault()
        const form = event.currentTarget
        const value = String(new FormData(form).get('credential') ?? '').trim()
        if (!value) return
        form.reset()
        void onSave(value)
      }}>
        <label className="min-w-48 flex-1 space-y-1 text-sm">
          {source} {kind}
          <Input name="credential" type="password" autoComplete="new-password" maxLength={512} required
            placeholder={hasSaved ? `Enter a replacement ${short}` : `Optional ${short}`} />
        </label>
        <Button type="submit" disabled={busy}>Save {short}</Button>
        {hasSaved && (
          <Button type="button" variant="outline" disabled={busy} onClick={() => {
            if (window.confirm(`Clear the saved ${source} ${kind} for all projects?`)) void onClear()
          }}>Clear saved {short}</Button>
        )}
        <Button type="button" variant="outline" disabled={busy} onClick={() => void onTest()}>
          Test current access
        </Button>
      </form>
      {children}
    </section>
  )
}
