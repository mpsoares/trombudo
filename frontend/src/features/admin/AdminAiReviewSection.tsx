import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Gauge, GitPullRequest, ShieldCheck, Wrench } from 'lucide-react'
import type { components } from '@/api/schema'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Textarea } from '@/components/ui/textarea'
import { Field } from '@/features/licenses/package-approval-ui'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { probeDraft, providerDraft } from './ai-review'
import { AiFixUsagePanel } from './AiFixUsagePanel'
import { AiCostHistory } from './AiCostHistory'
import { AiUsagePanel } from './AiUsagePanel'

type Settings = components['schemas']['AiReviewSettingsResponse']
const settingsKey = ['ai-review', 'settings']
const limits = [
  ['monthlyTokenLimit', 'Monthly token cap', Number.MAX_SAFE_INTEGER],
  ['maxDiffBytes', 'Maximum diff bytes', 1048576],
  ['maxFilesPerReview', 'Files per review', 500],
  ['maxOutputTokens', 'Output tokens per review', 128000],
  ['maxContextBytes', 'Maximum code context bytes', 262144],
  ['maxContextEntries', 'Code context snippets per review', 50],
  ['inputCostPerMillionUsd', 'USD per 1M input tokens', 999999.9999],
  ['outputCostPerMillionUsd', 'USD per 1M output tokens', 999999.9999],
] as const

export function AdminAiReviewSection() {
  const settings = useQuery({
    queryKey: settingsKey,
    queryFn: async () => {
      const { data } = await apiClient.GET('/api/v1/admin/ai-review/settings')
      if (!data) throw new Error('Could not load AI Review settings.')
      return data
    },
    gcTime: 0,
    refetchOnWindowFocus: false,
  })
  return (
    <div className="space-y-6">
      <AiCostHistory />
      <AiUsagePanel />
      <AiFixUsagePanel />
      {settings.isPending && <p role="status">Loading settings…</p>}
      {settings.isError && <p role="alert" className="text-destructive">{settings.error.message}</p>}
      {settings.data && <SettingsForm saved={settings.data} />}
    </div>
  )
}

function SettingsForm({ saved }: { saved: Settings }) {
  const client = useQueryClient()
  const [enabled, setEnabled] = useState(saved.enabled)
  const [url, setUrl] = useState(saved.baseUrl ?? '')
  const [custom, setCustom] = useState(saved.authHeaderName.toLowerCase() !== 'authorization')
  const [clear, setClear] = useState(false)
  const [pending, setPending] = useState<'test' | 'save' | null>(null)
  const [feedback, setFeedback] = useState<{ test: boolean; message: string; ok: boolean }>()
  const changed = !!saved.baseUrl && url.trim() !== saved.baseUrl
  const hint = changed ? 'Base URL changed. Enter a new key or choose to clear the previous key.' :
    saved.hasApiKey ? 'A key is stored. Leave blank to keep it.' : 'Leave blank for a provider without authentication.'

  async function submit(form: HTMLFormElement, test: boolean) {
    setFeedback(undefined)
    setPending(test ? 'test' : 'save')
    try {
      const body = providerDraft(saved, new FormData(form))
      if (test) {
        const { data, error } = await apiClient.POST('/api/v1/admin/ai-review/test-connection', { body: probeDraft(saved, body) })
        if (!data) throw new Error(extractErrorMessage(error, 'Connection test failed.'))
        const message = (data.ok ? 'Connected to ' + data.model : data.error ?? 'Connection failed') + ' · ' + data.latencyMs + ' ms'
        setFeedback({ test, ok: data.ok, message })
      } else {
        const { data, error } = await apiClient.PUT('/api/v1/admin/ai-review/settings', { body })
        if (!data) throw new Error(extractErrorMessage(error, 'Could not save settings.'))
        client.setQueryData(settingsKey, data)
        void client.invalidateQueries({ queryKey: ['project-ai-settings'] })
        setUrl(data.baseUrl ?? '')
        setClear(false)
        const key = form.elements.namedItem('apiKey')
        if (key instanceof HTMLInputElement) key.value = ''
        setFeedback({ test, ok: true, message: 'AI Review settings saved.' })
      }
      void client.invalidateQueries({ queryKey: ['ai-review', 'usage'] })
      void client.invalidateQueries({ queryKey: ['ai-fix', 'usage'] })
    } catch (error) {
      setFeedback({ test, ok: false, message: error instanceof Error ? error.message : 'Request failed.' })
    } finally {
      setPending(null)
    }
  }

  const result = feedback && <p role={feedback.ok ? 'status' : 'alert'} className={feedback.ok ? 'text-sm' : 'text-sm text-destructive'}>{feedback.message}</p>
  return (
    <form onSubmit={e => { e.preventDefault(); void submit(e.currentTarget, false) }} onChange={() => setFeedback(undefined)}>
      <fieldset disabled={!!pending} className="min-w-0 space-y-6">
        <Card data-tour="admin.ai-provider">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base"><GitPullRequest className="size-4 text-primary" /> AI Review provider</CardTitle>
            <CardDescription>Use an OpenAI-compatible provider. Each project must also opt in.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <label className="flex items-center gap-2 text-sm font-medium">
              <input type="checkbox" name="enabled" checked={enabled} onChange={e => setEnabled(e.target.checked)} /> Enable AI reviews
            </label>
            <div className="grid gap-4 md:grid-cols-2">
              <Field id="baseUrl" label="Base URL" hint="The portal appends /chat/completions.">
                <Input type="url" name="baseUrl" id="baseUrl" value={url} required={enabled} placeholder="https://provider.example/v1"
                  onChange={e => { setUrl(e.target.value); setClear(false) }} />
              </Field>
              <Field id="model" label="Model">
                <Input id="model" name="model" maxLength={120} required={enabled} defaultValue={saved.model ?? ''} />
              </Field>
              <div className="space-y-3">
                <Field id="auth" label="Authentication">
                  <Select id="auth" value={custom ? 'custom' : 'bearer'} onChange={e => setCustom(e.target.value === 'custom')}>
                    <option value="bearer">Bearer (Authorization)</option><option value="custom">Custom header</option>
                  </Select>
                </Field>
                {custom && <Field id="authHeaderName" label="Header name">
                  <Input id="authHeaderName" name="authHeaderName" required pattern="[a-zA-Z0-9\-]+" maxLength={64}
                    defaultValue={saved.authHeaderName.toLowerCase() === 'authorization' ? 'api-key' : saved.authHeaderName} />
                </Field>}
              </div>
              <Field id="apiVersionQuery" label="API version (optional)">
                <Input id="apiVersionQuery" name="apiVersionQuery" maxLength={40} defaultValue={saved.apiVersionQuery ?? ''} />
              </Field>
              <Field id="outputTokenParameter" label="Output token parameter">
                <Select id="outputTokenParameter" name="outputTokenParameter" defaultValue={saved.outputTokenParameter}>
                  <option>max_tokens</option><option>max_completion_tokens</option>
                </Select>
              </Field>
              <Field id="temperature" label="Temperature" hint="Leave blank to omit this parameter.">
                <Input id="temperature" name="temperature" type="number" min={0} max={2} step="any" defaultValue={saved.temperature ?? ''} />
              </Field>
              <Field id="apiKey" label={changed ? 'New API key' : 'API key'} hint={hint}>
                <Input key={url} id="apiKey" name="apiKey" type="password" autoComplete="new-password" maxLength={4096}
                  required={changed && !clear} disabled={clear} />
              </Field>
              {(saved.hasApiKey || changed) && <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" name="clearApiKey" checked={clear} onChange={e => setClear(e.target.checked)} /> Clear the key and save without credentials
              </label>}
            </div>
            <div className="flex flex-wrap items-center gap-3">
              <Button type="button" variant="outline" onClick={e => {
                const form = e.currentTarget.form
                if (form?.reportValidity()) void submit(form, true)
              }}>{pending === 'test' ? 'Testing…' : 'Test connection'}</Button>
              {feedback?.test ? result : <span className="text-xs text-muted-foreground">Sends a short prompt without code. Uses the values above without saving.</span>}
            </div>
          </CardContent>
        </Card>
        <Card data-tour="admin.ai-privacy">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base"><ShieldCheck className="size-4 text-primary" /> Privacy & retention</CardTitle>
            <CardDescription>Retention controls what the portal stores. Check the provider’s own retention policy before enabling reviews.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4 text-sm">
            <p className="rounded-md border border-amber-500/40 bg-amber-500/10 p-3">
              The provider receives changed lines, nearby code, file paths, package and advisory details, and your guidance.
              Secret filtering can miss credentials. The portal keeps finding metadata, including titles and locations.
              Flagged snippets also allow storage of code, explanations and suggested fixes for projects that opt in.
            </p>
            <div className="grid gap-4 sm:grid-cols-2">
              <Field id="snippetRetentionMode" label="Maximum retention">
                <Select id="snippetRetentionMode" name="snippetRetentionMode" defaultValue={saved.snippetRetentionMode}>
                  <option value="MetadataOnly">Metadata only</option><option value="FlaggedSnippets">Flagged snippets</option>
                </Select>
              </Field>
              <Field id="snippetRetentionDays" label="Flagged content retention (days)">
                <Input id="snippetRetentionDays" name="snippetRetentionDays" type="number" required min={1} max={365} defaultValue={saved.snippetRetentionDays} />
              </Field>
            </div>
            <div className="space-y-1 border-t pt-4">
              <label className="flex items-center gap-2 font-medium">
                <input type="checkbox" name="allowCodeContext" defaultChecked={saved.allowCodeContext} />
                Allow opt-in intelligent code context
              </label>
              <p className="text-xs text-muted-foreground">
                When a project also opts in, the CLI may include bounded enclosing methods, class headers and referenced security helpers from committed production files. Context is scrubbed, treated as untrusted evidence, never stored in the portal database, and counts toward token limits.
              </p>
            </div>
            <PurgeContent />
          </CardContent>
        </Card>
        <Card data-tour="admin.ai-limits">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base"><Gauge className="size-4 text-primary" /> Budgets & limits</CardTitle>
            <CardDescription>Prices are optional. Set both for complete estimates on future calls.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
              {limits.map(([name, label, max]) => {
                const price = name.includes('Cost')
                return <Field key={name} id={name} label={label}>
                  <Input type="number" name={name} id={name} min={price ? 0 : 1} max={max} step={price ? 0.0001 : 1} required={!price} defaultValue={saved[name] ?? ''} />
                </Field>
              })}
            </div>
            <Field id="customOrgGuidance" label="Organization security guidance (optional)" hint="Sent to the provider with every review. Keep secrets out.">
              <Textarea id="customOrgGuidance" name="customOrgGuidance" maxLength={2000} defaultValue={saved.customOrgGuidance ?? ''} />
            </Field>
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base"><Wrench className="size-4 text-primary" /> Developer AI Fix Pool</CardTitle>
            <CardDescription>
              Controls local CLI AI Fix proposals authenticated with user Personal Access Tokens. Separate from CI PR review budgets and the CI review enable switch.
              Setting the global cap to 0 pauses Portal AI Fix for all developers without clearing individual developer budgets.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <p className="rounded-md border border-muted bg-muted/40 p-3 text-xs text-muted-foreground">
              Portal AI Fix processes source excerpts and patches strictly in memory and logs token metadata only. Each request reserves the full serialized prompt UTF-8 byte count plus output tokens on admission — size developer budgets accordingly.
            </p>
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
              <Field id="aiFixMonthlyTokenLimit" label="Global AI Fix monthly token cap" hint="0 pauses Portal AI Fix globally.">
                <Input type="number" name="aiFixMonthlyTokenLimit" id="aiFixMonthlyTokenLimit" min={0} max={Number.MAX_SAFE_INTEGER} required defaultValue={saved.aiFixMonthlyTokenLimit ?? 0} />
              </Field>
              <Field id="aiFixModel" label="AI Fix model (optional)" hint="Leave blank to reuse the AI Review model.">
                <Input id="aiFixModel" name="aiFixModel" maxLength={120} placeholder="Reuse AI Review model" defaultValue={saved.aiFixModel ?? ''} />
              </Field>
              <Field id="aiFixMaxOutputTokens" label="Max output tokens" hint="256 to 32,000.">
                <Input type="number" name="aiFixMaxOutputTokens" id="aiFixMaxOutputTokens" min={256} max={32000} required defaultValue={saved.aiFixMaxOutputTokens ?? 4000} />
              </Field>
              <Field id="aiFixMaxPatchFiles" label="Max files per proposal" hint="1 to 25.">
                <Input type="number" name="aiFixMaxPatchFiles" id="aiFixMaxPatchFiles" min={1} max={25} required defaultValue={saved.aiFixMaxPatchFiles ?? 8} />
              </Field>
              <Field id="aiFixMaxPayloadBytes" label="Max payload bytes" hint="4,096 to 262,144.">
                <Input type="number" name="aiFixMaxPayloadBytes" id="aiFixMaxPayloadBytes" min={4096} max={262144} required defaultValue={saved.aiFixMaxPayloadBytes ?? 65536} />
              </Field>
            </div>
          </CardContent>
        </Card>
        <div className="flex flex-wrap items-center gap-3">
          <Button type="submit" value="save">{pending === 'save' ? 'Saving…' : 'Save AI Review settings'}</Button>
          {!feedback?.test && result}
        </div>
      </fieldset>
    </form>
  )
}

function PurgeContent() {
  const [confirm, setConfirm] = useState(false)
  const purge = useMutation({
    mutationFn: async () => {
      const { data } = await apiClient.POST('/api/v1/admin/ai-review/purge-snippets')
      if (!data) throw new Error('Could not purge stored content.')
      return data.purged
    },
    onSettled: () => setConfirm(false),
  })
  return (
    <div className="space-y-2 border-t pt-4">
      {confirm ? <>
        <p>Remove code, explanations and fixes from every project permanently? Metadata stays. Save metadata only first to prevent new storage.</p>
        <div className="flex gap-2">
          <Button type="button" variant="outline" disabled={purge.isPending} onClick={() => setConfirm(false)}>Cancel</Button>
          <Button type="button" variant="destructive" disabled={purge.isPending} onClick={() => purge.mutate()}>Confirm purge</Button>
        </div>
      </> : <Button type="button" variant="outline" className="h-auto whitespace-normal py-2 text-destructive" onClick={() => { purge.reset(); setConfirm(true) }}>
        Purge all stored code and explanations now
      </Button>}
      {purge.isSuccess && <p role="status">Cleared content from {purge.data} {Number(purge.data) === 1 ? 'finding' : 'findings'}.</p>}
      {purge.isError && <p role="alert" className="text-destructive">Purge failed. Check the audit log before retrying.</p>}
    </div>
  )
}
