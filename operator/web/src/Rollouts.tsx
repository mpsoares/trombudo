import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import type { components } from '@/api/schema'
import { api, read, type Company } from '@/api/client'
import { Button } from '@/components/button'

const channels = ['Beta', 'Preview', 'Stable']
const utc = (value: string) => new Date(value).toISOString().slice(0, 16).replace('T', ' ')
type Selection = components['schemas']['Selection']

export function Rollouts({ companies }: { companies: Company[] }) {
  const client = useQueryClient()
  const [selected, setSelected] = useState<Selection[]>([])
  const [start, setStart] = useState('')
  const [end, setEnd] = useState('')
  const query = useQuery({
    queryKey: ['rollouts'], queryFn: () => read(api.GET('/api/companies/rollouts')),
    retry: false, refetchInterval: 10000,
  })
  const release = query.data?.release
  const targets = [...selected].sort((a, b) => channels.indexOf(a.channel) - channels.indexOf(b.channel))
  const save = useMutation({
    mutationFn: async () => {
      if (!release || !targets.length || !start || end <= start) throw new Error('Choose a release, companies and a valid UTC window.')
      return read(api.POST('/api/companies/rollouts', { body: { release, start: start + 'Z', end: end + 'Z', targets } }))
    },
    onSuccess: () => {
      setSelected([])
      void query.refetch()
    },
  })
  const advance = useMutation({
    mutationFn: ({ id, name }: { id: string; name: string }) =>
      read(api.POST('/api/companies/rollouts/{id}/next/{name}', { params: { path: { id, name } } })),
    onSettled: async () => {
      await query.refetch()
      await client.invalidateQueries({ queryKey: ['companies'] })
    },
  })
  return <section className="space-y-4 rounded-lg border p-4 text-sm">
    <h2 className="text-lg font-semibold">Controlled upgrades</h2>
    {query.isLoading && <p>Loading rollout history…</p>}
    {query.error && <p role="alert">{query.error.message}</p>}
    {query.data && !release && <p>No compatible bundled chart and image release.</p>}
    {release && <form className="space-y-3" onSubmit={event => { event.preventDefault(); save.mutate() }}>
      <p>Portal image and chart · <strong>{release.version}</strong></p>
      <p className="break-all font-mono text-xs">Chart SHA-256 · {release.chartSha256}</p>
      {companies.filter(c => c.state === 'Running' && !c.maintenance && c.versionStatus === 'Behind' && c.version).map(c =>
        <label key={c.name} className="flex items-center justify-between gap-2">
          {c.name} · {c.version} → {release.version}
          <select className="rounded border p-1" value={selected.find(t => t.company === c.name)?.channel ?? ''}
            onChange={event => {
              const next = selected.filter(t => t.company !== c.name)
              if (event.target.value) next.push({ company: c.name, fromVersion: c.version!, channel: event.target.value })
              setSelected(next)
            }}>
            <option value="">Exclude</option>
            {channels.map(value => <option key={value}>{value}</option>)}
          </select>
        </label>)}
      <div className="flex flex-wrap gap-4">
        <label>Start UTC <input required type="datetime-local" value={start} onChange={e => setStart(e.target.value)} /></label>
        <label>End UTC <input required type="datetime-local" value={end} onChange={e => setEnd(e.target.value)} /></label>
      </div>
      <p>{targets.length ? targets.map((t, i) => (i ? '' : 'Canary · ') + t.company + ' (' + t.channel + ')').join(' → ') : 'Select eligible companies to preview the order.'}</p>
      <p>Each step needs confirmation during the window. A failed backup or upgrade stops the plan. No automatic rollback.</p>
      <Button disabled={!targets.length || !start || end <= start || save.isPending || query.isError}>Save plan</Button>
    </form>}
    {(save.error || advance.error) && <p role="alert">{(save.error ?? advance.error)?.message}</p>}
    {query.data?.plans.map(({ plan, attempts, state, next }) => <article key={plan.id} className="space-y-2 border-t pt-3">
      <strong>{plan.release.version} · {state}</strong>
      <p>{utc(plan.start)} – {utc(plan.end)} UTC</p>
      {plan.targets.map(({ selection }, index) => {
        const op = attempts.find(o => o.company === selection.company)
        return <p key={selection.company}>{index === 0 && 'Canary · '}{selection.channel} · {selection.company} · {selection.fromVersion} → {plan.release.version} · {op?.result ?? 'Pending'} {op?.error}</p>
      })}
      {next && <Button disabled={query.isError || advance.isPending}
        onClick={() => advance.mutate({ id: plan.id, name: next })}>Back up and upgrade {next}</Button>}
    </article>)}
  </section>
}
