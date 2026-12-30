import { useState, type FormEvent } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { CheckCircle2, GitPullRequest } from 'lucide-react'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Textarea } from '@/components/ui/textarea'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { formatDateTime } from '@/lib/format'
import { Notice, PublicConsent, RepositoryField } from './github-fields'
import { asksForConsent, connectionState, findRepository, missingPermissions, repositoryId } from './github-settings'
import { useGitHubConnection, useGitHubSettings, useIntegrationProvider } from './use-integration-provider'

type Settings = components['schemas']['GitHubSettingsResponse']
type Update = components['schemas']['UpdateGitHubSettingsRequest']
type Delivery = components['schemas']['UnresolvedGitHubDelivery']

export function GitHubCard() {
  const queryClient = useQueryClient()
  const provider = useIntegrationProvider()
  const settings = useGitHubSettings()
  const connection = useGitHubConnection(settings.data?.connected === true)
  const [removing, setRemoving] = useState(false)

  const save = useMutation({
    mutationFn: async (body: Update) => {
      const { data, error } = await apiClient.PUT('/api/v1/integrations/github', { body })
      if (error || !data) throw new Error(extractErrorMessage(error, 'Failed to save the GitHub settings'))
      return data
    },
    onSuccess: (data) => {
      setRemoving(false)
      queryClient.setQueryData(['integrations', 'github'], data)
      void queryClient.invalidateQueries({ queryKey: ['integrations'] })
      void queryClient.invalidateQueries({ queryKey: ['work-items'] })
    },
  })

  const state = connectionState(settings.data?.connected === true, connection)
  return (
    <Card data-tour="admin.github">
      <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="space-y-1">
          <CardTitle className="flex flex-wrap items-center gap-2 text-base">
            <GitPullRequest className="h-4 w-4 text-primary" />
            GitHub
            {provider.data && provider.data.provider !== 'GitHub' && <Badge variant="outline">Not selected, nothing is sent</Badge>}
          </CardTitle>
          <CardDescription>
            Connects a GitHub App of your organization on github.com. It needs the permissions Metadata (read), Issues (write)
            and Pull requests (write), and only for the repositories that you choose.
          </CardDescription>
        </div>
        {settings.data?.connected && (
          <Button type="button" size="sm" variant="outline" disabled={connection.isFetching} onClick={() => void connection.refetch()}>
            {connection.isFetching ? 'Checking…' : 'Check connection'}
          </Button>
        )}
      </CardHeader>
      <CardContent className="space-y-4">
        {settings.isPending && <p role="status" className="text-sm text-muted-foreground">Loading the GitHub settings…</p>}
        {settings.isError && <Notice kind="err">{settings.error.message}</Notice>}
        {settings.data && (
          <>
            {state === 'unconfigured' && <Notice kind="warn">Not connected. Enter the App ID, the installation ID and the private key.</Notice>}
            {state === 'checking' && <p role="status" className="text-sm text-muted-foreground">Checking the connection…</p>}
            {state === 'inaccessible' && <Notice kind="err">{connection.error?.message}</Notice>}
            {state === 'suspended' && <Notice kind="err">The installation is suspended. Resume it in the GitHub organization settings.</Notice>}
            {state === 'limited' && connection.data && (
              <Notice kind="warn">
                Connected as {connection.data.app} on {connection.data.account}. Missing permissions: {missingPermissions(connection.data).join('; ')}.
              </Notice>
            )}
            {state === 'ready' && connection.data && (
              <Notice kind="ok">
                Connected as {connection.data.app} on {connection.data.account}, with access to{' '}
                {connection.data.repositories.length}{connection.data.repositoriesComplete ? '' : ' or more'} repositories.
                The check only reads. GitHub grants write access, but no test issue or comment was created.
              </Notice>
            )}
            <SettingsForm key={String(settings.data.revision)} saved={settings.data} connection={connection.data} pending={save.isPending}
              onSave={(body) => save.mutate(body)} onRemove={() => { save.reset(); setRemoving(true) }} onChange={() => save.reset()} />
            {save.isSuccess && <Notice kind="ok">GitHub settings saved.</Notice>}
            {save.isError && !removing && <Notice kind="err">{save.error.message}</Notice>}
            {settings.data.unresolvedDeliveries.length > 0 && <Unresolved deliveries={settings.data.unresolvedDeliveries} />}
            {removing && (
              <Dialog open title="Remove the GitHub credentials?" onClose={() => { if (!save.isPending) setRemoving(false) }}>
                <div className="space-y-4 text-sm">
                  <p>
                    The portal forgets the App ID, the installation ID and the private key, and every permission to write to public
                    repositories ends. Tickets and comments for GitHub fail until you connect again. Existing issues stay.
                  </p>
                  {save.isError && <Notice kind="err">{save.error.message}</Notice>}
                  <div className="flex justify-end gap-2">
                    <Button type="button" variant="outline" disabled={save.isPending} onClick={() => setRemoving(false)}>Cancel</Button>
                    <Button type="button" variant="destructive" disabled={save.isPending}
                      onClick={() => save.mutate({
                        revision: settings.data.revision, removeCredentials: true,
                        centralRepositoryId: settings.data.central.repositoryId, allowPublicCentralIssues: false, autoCreateAdvisoryIssues: false,
                      })}>
                      {save.isPending ? 'Removing…' : 'Remove credentials'}
                    </Button>
                  </div>
                </div>
              </Dialog>
            )}
          </>
        )}
      </CardContent>
    </Card>
  )
}

function SettingsForm({ saved, connection, pending, onSave, onRemove, onChange }: {
  saved: Settings
  connection?: components['schemas']['GitHubConnectionTest']
  pending: boolean
  onSave: (body: Update) => void
  onRemove: () => void
  onChange: () => void
}) {
  const savedCentral = saved.central.repositoryId == null ? '' : String(saved.central.repositoryId)
  const [appId, setAppId] = useState(String(saved.appId ?? ''))
  const [installationId, setInstallationId] = useState(String(saved.installationId ?? ''))
  const [privateKey, setPrivateKey] = useState('')
  const [central, setCentral] = useState(savedCentral)
  const [allowPublic, setAllowPublic] = useState(saved.publicCentralIssuesAllowed)
  const [automatic, setAutomatic] = useState(saved.autoCreateAdvisoryIssues)
  const repository = findRepository(connection?.repositories, central)
  const consent = asksForConsent(central, repository)
  const centralId = repositoryId(central)

  function submit(e: FormEvent) {
    e.preventDefault()
    if (centralId === undefined) return
    onSave({
      revision: saved.revision,
      appId: appId.trim() || null,
      installationId: installationId.trim() || null,
      privateKey: privateKey.trim() || null,
      removeCredentials: false,
      centralRepositoryId: centralId,
      allowPublicCentralIssues: consent && allowPublic,
      autoCreateAdvisoryIssues: automatic && centralId !== null,
    })
  }

  return (
    <form onSubmit={submit} onChange={onChange}>
      <fieldset disabled={pending} className="min-w-0 space-y-4">
        <div className="grid gap-3 sm:grid-cols-2">
          <div className="space-y-1.5">
            <label htmlFor="github-app-id" className="text-sm font-medium">App ID</label>
            <Input id="github-app-id" inputMode="numeric" pattern="\d*" value={appId} onChange={(e) => setAppId(e.target.value)} />
          </div>
          <div className="space-y-1.5">
            <label htmlFor="github-installation-id" className="text-sm font-medium">Installation ID</label>
            <Input id="github-installation-id" inputMode="numeric" pattern="\d*" value={installationId} onChange={(e) => setInstallationId(e.target.value)} />
          </div>
        </div>
        <div className="space-y-1.5">
          <div className="flex items-center justify-between">
            <label htmlFor="github-private-key" className="text-sm font-medium">Private key (PEM)</label>
            {saved.hasPrivateKey && (
              <Badge variant="outline" className="gap-1 border-emerald-200 bg-emerald-50 text-emerald-700">
                <CheckCircle2 className="h-3 w-3" />
                Key stored
              </Badge>
            )}
          </div>
          <Textarea id="github-private-key" rows={3} autoComplete="off" spellCheck={false} value={privateKey} onChange={(e) => setPrivateKey(e.target.value)}
            className="font-mono text-xs"
            placeholder={saved.hasPrivateKey ? 'Leave blank to keep the stored key (write-only)' : 'Paste the private key of the GitHub App (write-only)'} />
          <p className="text-xs text-muted-foreground">The key is stored encrypted and never shown again.</p>
        </div>
        <RepositoryField id="github-central" label="Central repository (optional)" empty="None" value={central} saved={saved.central}
          connection={connection} onChange={(value) => { setCentral(value); setAllowPublic(false) }} />
        <p className="text-xs text-muted-foreground">
          Receives watchlist advisories and the issues of projects that are set to Central. It never receives pull request comments.
        </p>
        {centralId === undefined && <Notice kind="err">Enter a numeric repository ID.</Notice>}
        {consent && (
          <PublicConsent kind="issues" isPublic={repository?.visibility === 'public'}
            repository={repository?.name ?? (central === savedCentral ? saved.central.repository : null) ?? `repository ${central}`} checked={allowPublic} onChange={setAllowPublic} />
        )}
        <label className="flex cursor-pointer items-center gap-2 text-sm">
          <input type="checkbox" checked={automatic && central !== ''} disabled={central === ''} onChange={(e) => setAutomatic(e.target.checked)}
            className="h-4 w-4 rounded border-input" />
          Create issues automatically for watchlist rules that ask for a work item
        </label>
        {central === '' && <p className="text-xs text-muted-foreground">Choose a central repository first. Without one, advisories stay visible in the portal only.</p>}
        <div className="flex flex-wrap gap-2">
          <Button type="submit">{pending ? 'Saving…' : 'Save GitHub settings'}</Button>
          {(saved.hasPrivateKey || saved.appId != null) && <Button type="button" variant="outline" onClick={onRemove}>Remove credentials…</Button>}
        </div>
      </fieldset>
    </form>
  )
}

function Unresolved({ deliveries }: { deliveries: Delivery[] }) {
  const queryClient = useQueryClient()
  const [releasing, setReleasing] = useState<Delivery | null>(null)
  const release = useMutation({
    mutationFn: async (deliveryKey: string) => {
      const { data, error } = await apiClient.POST('/api/v1/integrations/github/deliveries/release', { body: { deliveryKey } })
      if (error || !data) throw new Error(extractErrorMessage(error, 'Failed to release the delivery'))
      return data
    },
    onSuccess: (data) => {
      queryClient.setQueryData(['integrations', 'github'], data)
      setReleasing(null)
    },
  })
  const place = (delivery: Delivery) => delivery.repository ?? `repository ${delivery.repositoryId}`
  const what = (delivery: Delivery) => (delivery.operation === 'Issues' ? 'An issue' : 'A pull request comment')
  return (
    <div className="space-y-2 rounded-md border border-amber-300 bg-amber-50 p-3 text-xs text-amber-950">
      <p className="font-semibold">Deliveries with an unknown result</p>
      <p>
        GitHub did not confirm these. Try the same action again first: the portal looks for what it created and links it.
        Release a delivery only when you looked in the repository and found nothing.
      </p>
      <ul className="divide-y divide-amber-200">
        {deliveries.map((delivery) => (
          <li key={delivery.deliveryKey} className="flex flex-wrap items-center justify-between gap-2 py-2 [overflow-wrap:anywhere]">
            <span>{what(delivery)} in {place(delivery)}, {formatDateTime(delivery.updatedAt)}</span>
            <Button type="button" size="sm" variant="outline" onClick={() => { release.reset(); setReleasing(delivery) }}>Release…</Button>
          </li>
        ))}
      </ul>
      {releasing && (
        <Dialog open title="Release this delivery?" onClose={() => { if (!release.isPending) setReleasing(null) }}>
          <div className="space-y-4 text-sm text-foreground">
            <p>
              The next attempt sends it again. If {what(releasing).toLowerCase()} already exists in {place(releasing)}, there will be two.
            </p>
            {release.isError && <Notice kind="err">{release.error.message}</Notice>}
            <div className="flex justify-end gap-2">
              <Button type="button" variant="outline" disabled={release.isPending} onClick={() => setReleasing(null)}>Cancel</Button>
              <Button type="button" disabled={release.isPending} onClick={() => release.mutate(releasing.deliveryKey)}>
                {release.isPending ? 'Releasing…' : 'I checked, release it'}
              </Button>
            </div>
          </div>
        </Dialog>
      )}
    </div>
  )
}
