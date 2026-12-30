import { useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import type { components } from '@/api/schema'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Field } from '@/features/licenses/package-approval-ui'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { Link } from '@/lib/router'
import { providerName } from '@/lib/work-items'

type Settings = components['schemas']['ProjectAiReviewSettingsResponse']
const endpoint = '/api/v1/projects/{id}/ai-review/settings'

export function ProjectAiReviewSettings({ projectId }: { projectId: string }) {
  const query = useQuery({
    queryKey: ['project-ai-settings', projectId],
    queryFn: async () => {
      const { data } = await apiClient.GET(endpoint, { params: { path: { id: projectId } } })
      if (!data) throw new Error('Could not load AI Review settings.')
      return data
    },
    gcTime: 0,
  })
  return (
    <Card data-tour="project.ai-settings">
      <CardHeader>
        <CardTitle className="text-base">AI Reviews</CardTitle>
        <CardDescription>Opt in to sending filtered PR changes and package context to the configured provider.
          Secret filtering can miss credentials. <Link className="text-primary hover:underline" to="/admin/ai-review">Review provider and privacy settings</Link>
        </CardDescription>
      </CardHeader>
      <CardContent>
        {query.isPending && <p role="status">Loading settings…</p>}
        {query.isError && <p role="alert" className="text-destructive">{query.error.message}</p>}
        {query.data && <ProjectForm id={projectId} saved={query.data} />}
      </CardContent>
    </Card>
  )
}

function ProjectForm({ id, saved }: { id: string; saved: Settings }) {
  const client = useQueryClient()
  const [comments, setComments] = useState(saved.postPrComments)
  const azure = saved.provider === 'AzureDevOps'
  const canPost = azure || (saved.provider === 'GitHub' && saved.gitHubRepository != null)
  const metadataOnly = saved.snippetRetentionMode !== 'FlaggedSnippets'
  const contextDisallowed = !saved.globalAllowCodeContext
  const save = useMutation({
    mutationFn: async (body: components['schemas']['UpdateProjectAiReviewSettings']) => {
      const { data, error } = await apiClient.PUT(endpoint, { params: { path: { id } }, body })
      if (!data) throw new Error(extractErrorMessage(error, 'Could not save AI Review settings.'))
      return data
    },
    onSuccess: data => client.setQueryData(['project-ai-settings', id], data),
  })

  function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault()
    const fields = new FormData(e.currentTarget)
    const text = (name: string) => String(fields.get(name) ?? '').trim() || null
    save.mutate({
      enabled: fields.has('enabled'),
      scopeMode: text('scopeMode')!,
      storeFlaggedSnippets: metadataOnly ? saved.storeFlaggedSnippets : fields.has('storeFlaggedSnippets'),
      includeCodeContext: contextDisallowed ? saved.includeCodeContext : fields.has('includeCodeContext'),
      dailyReviewLimit: text('dailyReviewLimit')!,
      monthlyTokenLimit: text('monthlyTokenLimit'),
      postPrComments: comments && canPost,
      // The fields are only shown for Azure DevOps. The saved values stay for switching back.
      azureRepositoryProject: azure ? text('azureRepositoryProject') : saved.azureRepositoryProject,
      azureRepositoryId: azure ? text('azureRepositoryId') : saved.azureRepositoryId,
      minInlineCommentSeverity: text('minInlineCommentSeverity')!,
      maxInlineComments: text('maxInlineComments')!,
    })
  }
  return (
    <form onSubmit={submit} onChange={() => save.reset()}>
      <fieldset disabled={save.isPending} className="min-w-0 space-y-4 text-sm">
        {!saved.globalEnabled && <p className="rounded-md bg-muted p-3">Reviews are disabled globally. This opt-in takes effect when the provider is enabled.</p>}
        <label className="flex items-center gap-2 font-medium">
          <input type="checkbox" name="enabled" defaultChecked={saved.enabled} /> Enable AI reviews for this project
        </label>
        <div className="grid gap-4 lg:grid-cols-3">
          <Field id="scopeMode" label="Scope">
            <Select id="scopeMode" name="scopeMode" defaultValue={saved.scopeMode}>
              <option value="AllProdChanges">All production changes</option>
              <option value="HotspotsAndDepsOnly">Hotspots and dependencies only</option>
            </Select>
          </Field>
          <Field id="dailyReviewLimit" label="Daily review limit">
            <Input required type="number" id="dailyReviewLimit" name="dailyReviewLimit" min={1} max={2147483647} defaultValue={saved.dailyReviewLimit} />
          </Field>
          <Field id="projectMonthlyLimit" label="Monthly token cap (optional)">
            <Input type="number" id="projectMonthlyLimit" name="monthlyTokenLimit" min={1} max={Number.MAX_SAFE_INTEGER}
              placeholder="Global cap only" defaultValue={saved.monthlyTokenLimit ?? ''} />
          </Field>
        </div>
        <label className="flex items-center gap-2" title={metadataOnly ? 'Global privacy settings allow metadata only.' : undefined}>
          <input type="checkbox" name="storeFlaggedSnippets" disabled={metadataOnly} defaultChecked={saved.storeFlaggedSnippets} />
          Store flagged snippets, explanations and suggested fixes
        </label>
        {metadataOnly && <p className="text-xs text-muted-foreground">Global retention allows metadata only. {saved.storeFlaggedSnippets && 'The saved opt-in will resume if this changes.'}</p>}
        <label className="flex items-center gap-2" title={contextDisallowed ? 'Global privacy settings currently disable code context.' : undefined}>
          <input type="checkbox" name="includeCodeContext" disabled={contextDisallowed} defaultChecked={saved.includeCodeContext} />
          Include bounded code context (enclosing methods, class headers and referenced security helpers)
        </label>
        {contextDisallowed && <p className="text-xs text-muted-foreground">Global privacy settings disable code context. {saved.includeCodeContext && 'The saved opt-in will resume if this changes.'}</p>}
        <div className="space-y-3 border-t pt-4">
          <h4 className="font-semibold">Pull request comments{saved.provider === 'None' ? '' : ` in ${providerName(saved.provider)}`}</h4>
          <PostingHint saved={saved} />
          <label className="flex items-center gap-2">
            <input type="checkbox" name="postPrComments" checked={comments && canPost} disabled={!canPost} onChange={e => setComments(e.target.checked)} />
            Post PR comments for this repository
          </label>
          <div className="grid gap-4 sm:grid-cols-2">
            {azure && <>
              <Field id="azureRepositoryProject" label="Azure DevOps project">
                <Input id="azureRepositoryProject" name="azureRepositoryProject" required={comments} maxLength={200} defaultValue={saved.azureRepositoryProject ?? ''} />
              </Field>
              <Field id="azureRepositoryId" label="Repository ID">
                <Input id="azureRepositoryId" name="azureRepositoryId" required={comments} maxLength={200} defaultValue={saved.azureRepositoryId ?? ''} />
              </Field>
            </>}
            <Field id="minInlineCommentSeverity" label="Minimum inline severity">
              <Select id="minInlineCommentSeverity" name="minInlineCommentSeverity" defaultValue={saved.minInlineCommentSeverity}>
                {['Critical', 'High', 'Medium', 'Low', 'Info'].map(value => <option key={value}>{value}</option>)}
              </Select>
            </Field>
            <Field id="maxInlineComments" label="Inline comment limit (0 for summary only)">
              <Input type="number" id="maxInlineComments" name="maxInlineComments" min={0} max={100} required defaultValue={saved.maxInlineComments} />
            </Field>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <Button type="submit">{save.isPending ? 'Saving…' : 'Save review settings'}</Button>
          {save.isSuccess && <p role="status">Project review settings saved.</p>}
          {save.isError && <p role="alert" className="text-destructive">{save.error.message}</p>}
        </div>
      </fieldset>
    </form>
  )
}

function PostingHint({ saved }: { saved: Settings }) {
  const setup = <Link className="text-primary hover:underline" to="/admin/integrations">Admin → Integrations</Link>
  if (saved.provider === 'GitHub') {
    return (
      <p className="text-muted-foreground [overflow-wrap:anywhere]">
        {saved.gitHubRepository
          ? <>Comments are posted to {saved.gitHubRepository}, and only for reviews of that repository. Pull requests from forks are skipped. Change the repository under {setup}.</>
          : <>No GitHub repository is bound to this project. Bind one under {setup}.</>}
      </p>
    )
  }
  if (saved.provider === 'AzureDevOps') {
    return (
      <p className="text-muted-foreground">
        Comments are posted only when the submitted repository matches the Azure DevOps project and repository ID below.
        Configure the connection and the Code (Read &amp; write) PAT under {setup}.
      </p>
    )
  }
  return <p className="text-muted-foreground">No provider is selected, so no comments are posted. Select one under {setup}.</p>
}
