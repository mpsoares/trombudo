import { useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Shuffle } from 'lucide-react'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Dialog } from '@/components/ui/dialog'
import { Select } from '@/components/ui/select'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { toNumber } from '@/lib/format'
import { providerName } from '@/lib/work-items'
import { Notice } from './github-fields'
import { useIntegrationProvider } from './use-integration-provider'

type Preview = components['schemas']['ProviderSwitchPreview']

export function IntegrationProviderCard() {
  const queryClient = useQueryClient()
  const provider = useIntegrationProvider()
  const [choice, setChoice] = useState<string>()
  const [saved, setSaved] = useState<string | null>(null)
  const current = provider.data?.provider
  const selected = choice ?? current ?? 'None'

  const preview = useMutation({
    mutationFn: async (target: string) => {
      const { data, error } = await apiClient.POST('/api/v1/integrations/provider/preview', { body: { provider: target } })
      if (error || !data) throw new Error(extractErrorMessage(error, 'Failed to preview the change'))
      return data
    },
    onMutate: () => setSaved(null),
  })
  const change = useMutation({
    mutationFn: async ({ provider: target, revision }: Preview) => {
      const { data, error } = await apiClient.PUT('/api/v1/integrations/provider', { body: { provider: target, revision, confirmed: true } })
      if (error || !data) throw new Error(extractErrorMessage(error, 'Failed to change the provider'))
      return data
    },
    onSuccess: (data) => {
      setSaved(data.provider)
      setChoice(undefined)
      preview.reset()
      // Links, destinations, reviews and dead letters all depend on the provider.
      return queryClient.invalidateQueries()
    },
  })

  function close() {
    if (change.isPending) return
    preview.reset()
    change.reset()
  }

  return (
    <Card data-tour="admin.provider">
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2 text-base">
          <Shuffle className="h-4 w-4 text-primary" />
          Tickets and pull request comments
          {current && <Badge variant={current === 'None' ? 'outline' : 'default'}>{providerName(current)}</Badge>}
        </CardTitle>
        <CardDescription>
          One provider receives all tickets and AI review comments of the company. You can prepare the other connection below.
          Nothing is sent to it until you select it here.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        {provider.isPending && <p role="status" className="text-sm text-muted-foreground">Loading the selected provider…</p>}
        {provider.isError && <Notice kind="err">{provider.error.message}</Notice>}
        {provider.data && (
          <div className="flex flex-wrap items-end gap-3">
            <div className="space-y-1.5">
              <label htmlFor="integration-provider" className="text-sm font-medium">Provider</label>
              <Select id="integration-provider" value={selected} onChange={(e) => setChoice(e.target.value)} className="sm:w-64">
                <option value="None">None</option>
                <option value="AzureDevOps">Azure DevOps{provider.data.azureDevOpsConfigured ? '' : ' (not configured)'}</option>
                <option value="GitHub">GitHub{provider.data.gitHubConnected ? '' : ' (not connected)'}</option>
              </Select>
            </div>
            <Button type="button" disabled={selected === current || preview.isPending} onClick={() => preview.mutate(selected)}>
              {preview.isPending ? 'Checking…' : 'Preview change'}
            </Button>
          </div>
        )}
        {preview.isError && <Notice kind="err">{preview.error.message}</Notice>}
        {saved && <Notice kind="ok">Selected: {providerName(saved)}.</Notice>}
      </CardContent>
      {preview.data && (
        <Dialog open title={`Change from ${providerName(preview.data.currentProvider)} to ${providerName(preview.data.provider)}?`} onClose={close}
          className="max-h-[90dvh] overflow-y-auto">
          <SwitchPreview preview={preview.data} />
          {change.isError && <div className="mt-4"><Notice kind="err">{change.error.message}</Notice></div>}
          <div className="mt-4 flex justify-end gap-2">
            <Button type="button" variant="outline" disabled={change.isPending} onClick={close}>Cancel</Button>
            <Button type="button" disabled={preview.data.blockedReason != null || change.isPending || change.isError} onClick={() => change.mutate(preview.data)}>
              {change.isPending ? 'Changing…' : 'Change provider'}
            </Button>
          </div>
        </Dialog>
      )}
    </Card>
  )
}

function SwitchPreview({ preview }: { preview: Preview }) {
  const missing = preview.projectsWithoutDestination
  const pending = toNumber(preview.pendingDeliveries)
  const unresolved = toNumber(preview.unresolvedDeliveries)
  const tickets = toNumber(preview.existingTickets)
  return (
    <div className="space-y-3 text-sm">
      {preview.blockedReason && <Notice kind="err">{preview.blockedReason}</Notice>}
      <ul className="list-disc space-y-1 pl-5">
        <li>Projects that use the new selection: {toNumber(preview.projects)}.</li>
        <li>Existing tickets stay where they are and keep their links ({tickets}).</li>
        <li>
          {pending === 0
            ? 'No delivery is waiting.'
            : `Waiting deliveries are stopped and moved to the dead letters (${pending}). They are not sent later, also not when you switch back.`}
        </li>
        {unresolved > 0 && <li>GitHub deliveries with an unknown result: {unresolved}. Settle them in the GitHub settings first.</li>}
        {preview.provider === 'None' && <li>No tickets and no pull request comments are created. Scans and triage continue.</li>}
      </ul>
      {missing.length > 0 && (
        <div className="space-y-1.5">
          <p className="font-medium">Projects that cannot create tickets yet ({missing.length}):</p>
          <ul className="max-h-52 divide-y overflow-y-auto rounded border text-xs">
            {missing.map((project) => (
              <li key={project.projectId} className="p-2 [overflow-wrap:anywhere]"><strong>{project.name}</strong>: {project.reason}</li>
            ))}
          </ul>
        </div>
      )}
    </div>
  )
}
