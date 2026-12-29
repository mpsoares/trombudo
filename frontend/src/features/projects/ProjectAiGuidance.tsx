import { useEffect, useRef, useState, type FormEvent } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Textarea } from '@/components/ui/textarea'
import { Field } from '@/features/licenses/package-approval-ui'
import { suggestedInstruction } from '@/features/ai-reviews/triage-feedback'
import { useUrlParam } from '@/lib/router'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { formatDateTime } from '@/lib/format'
import { ProfileEditor, ProfileText, RevisionProfiles, type ProfileSelection } from './ReviewProfiles'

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

const hasText = (revision?: Fields | null) => fields.some(([key]) => revision?.[key])
const hasGuidance = (revision?: Revision | null) => !!(hasText(revision) || revision?.profileId || revision?.componentRules?.length)

function GuidanceText({ revision }: { revision: Fields }) {
  if (!hasText(revision)) return null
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

function RevisionText({ revision, catalog }: { revision: Revision; catalog: components['schemas']['ReviewGuidanceState'] }) {
  if (!hasGuidance(revision)) return <p className="text-sm">Remove all project guidance.</p>
  return <>
    <GuidanceText revision={revision} />
    <RevisionProfiles revision={revision} catalog={catalog} />
  </>
}

export function AppliedGuidance({ reviewId, version }: { reviewId: string; version: number | string }) {
  const [open, setOpen] = useState(false)
  const query = useQuery({
    queryKey: ['applied-ai-guidance', reviewId],
    enabled: open,
    gcTime: 0,
    queryFn: async ({ signal }) => {
      const { data, error } = await apiClient.GET('/api/v1/ai-reviews/{reviewId}/guidance', {
        params: { path: { reviewId } }, signal, cache: 'no-store',
      })
      if (!data) throw new Error(extractErrorMessage(error, 'Could not load applied guidance.'))
      return data
    },
  })
  return (
    <details className="space-y-3" onToggle={event => setOpen(event.currentTarget.open)}>
      <summary className="cursor-pointer font-medium">Project guidance v{version}</summary>
      {open && query.isPending && <p role="status">Loading guidance…</p>}
      {query.isError && <p role="alert" className="text-destructive">{query.error.message}</p>}
      {query.data && <>
        <GuidanceText revision={query.data.fields} />
        {!hasText(query.data.fields) && !query.data.groups.length && <p>No additional project guidance.</p>}
        {query.data.groups.map(group => (
          <div className="space-y-1 border-l-2 pl-3" key={group.componentPath ?? ''}>
            <p className="break-all font-medium">{group.componentPath ?? 'Project default'} · {group.fileCount} {Number(group.fileCount) === 1 ? 'file' : 'files'}</p>
            <ProfileText profile={group.profile} />
            {group.instructions && <p className="whitespace-pre-wrap break-words">{group.instructions}</p>}
          </div>
        ))}
      </>}
    </details>
  )
}

export function ProjectAiGuidance({ projectId }: { projectId: string }) {
  const { canDecideAppSec } = useAuth()
  const path = { id: projectId }
  const [editing, setEditing] = useState<{ base: number; source: Fields | null; selection: ProfileSelection } | null>(null)
  const [check, setCheck] = useUrlParam('reviewCheck')
  const suggestion = suggestedInstruction(check)
  const suggestionPanel = useRef<HTMLDivElement>(null)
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
  const combined = [active?.instructions, suggestion].filter(Boolean).join('\n\n')
  useEffect(() => {
    if (suggestion && query.isSuccess) suggestionPanel.current?.scrollIntoView({ block: 'center' })
  }, [suggestion, query.isSuccess])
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
      if (suggestion) setCheck(null)
      setEditing(null)
      await query.refetch()
    },
  })

  function startProposal(withSuggestion: boolean) {
    save.reset()
    setEditing({
      base: latest,
      source: withSuggestion ? { ...active, instructions: combined } : active ?? null,
      selection: {
        profileId: active?.profileId,
        componentRules: active?.componentRules?.map(({ componentId, profileId, instructions }) => ({ componentId, profileId, instructions })),
      },
    })
  }

  function propose(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!editing) return
    const form = new FormData(event.currentTarget)
    const values: Fields = {}
    for (const [key] of fields) values[key] = String(form.get(key) ?? '').trim() || null
    save.mutate({ baseVersion: editing.base, fields: values, clear: false, ...editing.selection })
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
              {hasGuidance(active) ? <RevisionText revision={active} catalog={query.data} /> : <p className="text-sm">Project guidance cleared.</p>}
            </section>
          ) : <p className="text-sm text-muted-foreground">No project guidance has been approved.</p>}
          {pending && (
            <section className="space-y-3 rounded-md border bg-muted/30 p-4">
              <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                <Badge>Pending v{pending.version}</Badge>
                Proposed by {pending.proposedBy} · {formatDateTime(pending.proposedAt)}
              </div>
              <RevisionText revision={pending} catalog={query.data} />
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
          {suggestion && !editing && (
            <div ref={suggestionPanel} className="space-y-2 rounded-md border bg-muted/30 p-4 text-sm">
              <p className="font-medium">Suggested check from triage</p>
              <p>{suggestion}</p>
              {pending ? <p>Wait for the pending decision before proposing another change.</p> :
                combined.length > 2000 ? <p>Adding this check would exceed 2,000 characters. Edit the existing instructions manually.</p> :
                <Button type="button" size="sm" disabled={save.isPending} onClick={() => startProposal(true)}>
                  Add to editable draft
                </Button>}
              <Button type="button" variant="ghost" size="sm" onClick={() => setCheck(null)}>Dismiss</Button>
            </div>
          )}
          {editing ? (
            <form onSubmit={propose} className="space-y-4 border-t pt-4">
              <p className="text-sm">Choose a profile, add context or set a component override. Keep credentials, personal records and code out of the project history.</p>
              <ProfileEditor catalog={query.data} value={editing.selection} onChange={selection => setEditing({ ...editing, selection })} />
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
              <Button type="button" disabled={save.isPending} onClick={() => startProposal(false)}>
                Propose guidance
              </Button>
              {hasGuidance(active) && <Button type="button" variant="outline" disabled={save.isPending}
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
                  <RevisionText revision={item} catalog={query.data!} />
                </details>
              ))}
            </details>
          )}
        </>}
      </CardContent>
    </Card>
  )
}
