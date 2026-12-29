import { useState, type FormEvent } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Textarea } from '@/components/ui/textarea'
import { Field } from '@/features/licenses/package-approval-ui'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { formatDateTime } from '@/lib/format'

type Revision = components['schemas']['ProjectAiReviewGuidance']
type Fields = components['schemas']['ReviewGuidanceFields']
type Proposal = components['schemas']['ProposeReviewGuidance']
const endpoint = '/api/v1/projects/{id}/ai-review/guidance'
const fields = [
  ['purpose', 'Application purpose', 'What does the application do and who uses it?'],
  ['technologyStack', 'Technology stack', 'Languages, frameworks and storage'],
  ['architecture', 'Architecture', 'Services, tenant boundaries and shared infrastructure'],
  ['authentication', 'Authentication', 'Identity provider and authorization checks'],
  ['dataSensitivity', 'Sensitive data categories', 'Categories only, such as customer or financial data'],
  ['exposure', 'Exposure', 'Internet-facing endpoints and internal services'],
  ['instructions', 'Custom review instructions', 'Example: Check that every export respects tenant boundaries.'],
] as const satisfies readonly [keyof Fields, string, string][]

const hasText = (revision?: Revision | null) => fields.some(([key]) => revision?.[key])

function RevisionText({ revision }: { revision: Revision }) {
  if (!hasText(revision)) return <p className="text-sm">Remove all project guidance.</p>
  return (
    <dl className="grid gap-3 text-sm sm:grid-cols-2">
      {fields.map(([key, label]) => revision[key] && (
        <div key={key} className={key === 'instructions' ? 'sm:col-span-2' : undefined}>
          <dt className="text-xs font-medium text-muted-foreground">{label}</dt>
          <dd className="whitespace-pre-wrap break-words">{revision[key]}</dd>
        </div>
      ))}
    </dl>
  )
}

export function ProjectAiGuidance({ projectId }: { projectId: string }) {
  const { canDecideAppSec } = useAuth()
  const path = { id: projectId }
  const [editing, setEditing] = useState<{ base: number; source: Revision | null } | null>(null)
  const query = useQuery({
    queryKey: ['project-ai-guidance', projectId],
    gcTime: 0,
    queryFn: async ({ signal }) => {
      const { data, error } = await apiClient.GET(endpoint, { params: { path }, signal, cache: 'no-store' })
      if (!data) throw new Error(extractErrorMessage(error, 'Could not load review guidance.'))
      return data
    },
  })
  const { active, pending, recent = [] } = query.data ?? {}
  const latest = Number(recent[0]?.version ?? 0)
  const save = useMutation({
    gcTime: 0,
    mutationFn: async (change: Proposal | { version: number; decision: 'Approve' | 'Reject' }) => {
      const { data, error, response } = 'decision' in change
        ? await apiClient.POST('/api/v1/projects/{id}/ai-review/guidance/{version}/decision', {
            params: { path: { ...path, version: change.version } }, body: { decision: change.decision },
          })
        : await apiClient.POST(endpoint, { params: { path }, body: change })
      if (response.status === 409) await query.refetch()
      if (!data) throw new Error(extractErrorMessage(error, 'Could not save guidance.'))
      return data.status
    },
    onSuccess: async () => {
      setEditing(null)
      await query.refetch()
    },
  })

  function propose(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!editing) return
    const form = new FormData(event.currentTarget)
    const values: Fields = {}
    for (const [key] of fields) values[key] = String(form.get(key) ?? '').trim() || null
    save.mutate({ baseVersion: editing.base, fields: values, clear: false })
  }

  return (
    <Card data-tour="project.ai-guidance">
      <CardHeader>
        <CardTitle className="text-base">AI review guidance</CardTitle>
        <CardDescription>
          Give the reviewer project context and security checks. Approved guidance goes to the provider on future reviews.
          Organization guidance and mandatory rules take priority.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {query.isPending && <p role="status">Loading guidance…</p>}
        {query.isError && <p role="alert" className="text-destructive">{query.error.message}</p>}
        {query.data && <>
          {active ? (
            <section className="space-y-3">
              <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                <Badge variant="secondary">Active v{active.version}</Badge>
                Approved by {active.decidedBy} · {formatDateTime(active.decidedAt)}
              </div>
              {hasText(active) ? <RevisionText revision={active} /> : <p className="text-sm">Project guidance cleared.</p>}
            </section>
          ) : <p className="text-sm text-muted-foreground">No project guidance has been approved.</p>}
          {pending && (
            <section className="space-y-3 rounded-md border bg-muted/30 p-4">
              <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                <Badge>Pending v{pending.version}</Badge>
                Proposed by {pending.proposedBy} · {formatDateTime(pending.proposedAt)}
              </div>
              <RevisionText revision={pending} />
              {canDecideAppSec ? <>
                <p className="text-xs text-muted-foreground">Approval replaces the entire active version. Check for sensitive information before approving.</p>
                <div className="flex gap-2">
                  {(['Approve', 'Reject'] as const).map(decision => (
                    <Button type="button" key={decision} disabled={save.isPending} variant={decision === 'Approve' ? 'default' : 'outline'}
                      onClick={() => save.mutate({ version: Number(pending.version), decision })}>
                      {decision} v{pending.version}
                    </Button>
                  ))}
                </div>
              </> : <p className="text-xs text-muted-foreground">Awaiting an AppSec Auditor, Auditor or Admin decision.</p>}
            </section>
          )}
          {editing ? (
            <form onSubmit={propose} className="space-y-4 border-t pt-4">
              <p className="text-sm">All fields are optional. Revisions stay in the project history. Keep credentials, personal records and source code out.</p>
              <div className="grid gap-4 sm:grid-cols-2">
                {fields.map(([key, label, placeholder]) => {
                  const instructions = key === 'instructions'
                  const id = 'guidance-' + key
                  return (
                    <div key={key} className={instructions ? 'sm:col-span-2' : undefined}>
                      <Field id={id} label={label} hint={instructions ? 'Up to 2,000 characters' : undefined}>
                        <Textarea id={id} name={key} defaultValue={editing.source?.[key] ?? ''} maxLength={instructions ? 2000 : 500}
                          className={instructions ? 'min-h-28' : 'min-h-16'} placeholder={placeholder} />
                      </Field>
                    </div>
                  )
                })}
              </div>
              {editing.base !== latest && <p role="alert">Another version was submitted. Copy your edits before cancelling and reviewing the latest version.</p>}
              <div className="flex flex-wrap gap-2">
                <Button type="submit" disabled={save.isPending || editing.base !== latest}>Submit proposal</Button>
                <Button type="button" variant="outline" disabled={save.isPending} onClick={() => { setEditing(null); save.reset() }}>Cancel</Button>
              </div>
            </form>
          ) : !pending && (
            <div className="flex flex-wrap gap-2">
              <Button type="button" disabled={save.isPending} onClick={() => { save.reset(); setEditing({ base: latest, source: active ?? null }) }}>
                Propose guidance
              </Button>
              {hasText(active) && <Button type="button" variant="outline" disabled={save.isPending}
                onClick={() => save.mutate({ baseVersion: latest, fields: null, clear: true })}>Propose removal</Button>}
            </div>
          )}
          {save.isError && <p role="alert" className="text-sm text-destructive">{save.error.message}</p>}
          {save.isSuccess && <p role="status" className="text-sm">{save.data === 'Pending' ? 'Proposal submitted for approval.' : 'Decision saved.'}</p>}
          {recent.length > 0 && (
            <details className="space-y-2 border-t pt-3 text-sm">
              <summary className="cursor-pointer font-medium">Recent versions</summary>
              {recent.map(item => (
                <details key={item.version} className="space-y-2 rounded-md border p-3">
                  <summary className="cursor-pointer">v{item.version} · {item.status} · {formatDateTime(item.proposedAt)}</summary>
                  <p className="text-xs text-muted-foreground">Proposed by {item.proposedBy}
                    {item.decidedBy && <> · {item.status} by {item.decidedBy} · {formatDateTime(item.decidedAt)}</>}
                  </p>
                  <RevisionText revision={item} />
                </details>
              ))}
            </details>
          )}
        </>}
      </CardContent>
    </Card>
  )
}
