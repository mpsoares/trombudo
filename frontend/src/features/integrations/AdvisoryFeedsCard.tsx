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

  // Keep the write-only value out of the query cache and clear the input after submitting.
  async function update(token: string | null) {
    setBusy(true)
    setMessage('')
    try {
      const { error } = await apiClient.PUT(feedsPath, {
        body: { gitHubToken: token, clearSavedToken: token === null },
      })
      if (error) throw new Error(extractErrorMessage(error, 'Could not change the token'))
      await status.refetch()
      setMessage(token === null ? 'Saved token cleared.' : 'Token saved. Test the connection to verify access.')
    } catch (e) {
      setMessage(e instanceof Error ? e.message : 'Could not change the token.')
    } finally {
      setBusy(false)
    }
  }

  async function testConnection() {
    setBusy(true)
    setMessage('')
    try {
      const { error } = await apiClient.POST('/api/v1/integrations/advisory-feeds/test')
      setMessage(error ? extractErrorMessage(error, 'Connection failed') : 'GitHub advisory feed reachable.')
    } catch {
      setMessage('Connection failed. Check the portal API.')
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
          GitHub uses the saved token first, then GITHUB_TOKEN, then anonymous access.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        {status.isError && <p role="alert">{status.error.message}</p>}
        {current && (
          <>
            <p className="text-sm">GitHub access · <strong>
              {current.hasSavedToken ? 'Saved token' : current.hasEnvironmentToken ? 'Environment token' : 'Anonymous'}
            </strong></p>
            <form className="flex flex-wrap items-end gap-2" onSubmit={(event) => {
              event.preventDefault()
              const form = event.currentTarget
              const token = String(new FormData(form).get('token') ?? '').trim()
              if (!token) return
              form.reset()
              void update(token)
            }}>
              <label className="min-w-48 flex-1 space-y-1 text-sm">
                GitHub token
                <Input name="token" type="password" autoComplete="new-password" maxLength={512} required
                  placeholder={current.hasSavedToken ? 'Enter a replacement token' : 'Optional token'} />
              </label>
              <Button type="submit" disabled={busy}>Save token</Button>
              {current.hasSavedToken && (
                <Button type="button" variant="outline" disabled={busy} onClick={() => {
                  if (window.confirm('Clear the saved GitHub token for all projects?')) void update(null)
                }}>Clear saved token</Button>
              )}
              <Button type="button" variant="outline" disabled={busy} onClick={testConnection}>
                Test current access
              </Button>
            </form>
          </>
        )}
        <p className="text-xs text-muted-foreground">{nvdNotice}</p>
        <p role="status" className="text-sm text-muted-foreground">{busy || status.isPending ? 'Checking…' : message}</p>
      </CardContent>
    </Card>
  )
}
