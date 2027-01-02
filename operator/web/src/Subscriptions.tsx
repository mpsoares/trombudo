import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import type { components } from '@/api/schema'
import { api, read, type Company } from '@/api/client'
import { Button } from '@/components/button'

type ModuleOption = components['schemas']['ModuleOption']
const date = (value: string) => new Date(value).toISOString().slice(0, 16).replace('T', ' ')
const subscriptions = {
  queryKey: ['subscriptions'],
  queryFn: () => read(api.GET('/api/subscriptions')),
  staleTime: 15000,
  retry: false,
}

export function SubscriptionOverview({ owner }: { owner: boolean }) {
  const { data, error } = useQuery({ ...subscriptions, refetchInterval: 30000 })
  return <section className="mx-auto max-w-6xl space-y-2 px-8 py-4 text-sm">
    <h2 className="text-base font-semibold">Subscriptions · UTC</h2>
    {error && <p role="alert">Cannot read the subscription history.</p>}
    {data && <>
      <p>{data.configured ? `Stripe · ${data.live ? 'Live' : 'Test'}` : 'Stripe synchronization is not configured.'}
        {' '}Billing reflects the last successful lookup.</p>
      {data.records.length === 0 && <p>No subscriptions linked.</p>}
      {owner && <p className="text-muted-foreground">{data.configured
        ? 'Open Tenant settings to link or refresh a subscription and review plan changes.'
        : 'Configure a restricted Stripe key file and plan prices in the Operator. Docker accepts test mode only.'}</p>}
      {data.records.length > 0 && <div className="overflow-x-auto"><table className="w-full whitespace-nowrap text-left">
        <thead><tr>{['Company', 'Plan', 'State', 'Stripe status', 'Period start', 'Valid until', 'Grace ends', 'Last checked'].map(h =>
          <th className="py-2 pr-4" key={h}>{h}</th>)}</tr></thead>
        <tbody>{data.records.map(row => <tr key={row.name} className="border-t">
          <td className="pr-4">{row.name}</td><td className="pr-4">{row.plan}</td>
          <td className="pr-4 font-medium">{row.state}</td><td className="pr-4">{row.billingStatus}</td>
          {[row.start, row.until, row.graceEnd, row.checkedAt].map((at, i) => <td className="py-2 pr-4" key={i}>{date(at)}</td>)}
        </tr>)}</tbody>
      </table></div>}
    </>}
  </section>
}

export function SubscriptionEditor({ company, catalogue }: { company: Company; catalogue?: ModuleOption[] }) {
  const client = useQueryClient()
  const { data, error } = useQuery(subscriptions)
  const name = company.namespace === 'compose' ? 'local' : company.name
  const row = data?.records.find(r => r.name === name)
  const [id, setId] = useState('')
  const [event, setEvent] = useState('')
  const current = company.policy?.desired
  const target = row?.proposal
  const refresh = async () => {
    await Promise.all(['subscriptions', 'companies'].map(key => client.invalidateQueries({ queryKey: [key] })))
  }
  const sync = useMutation({
    mutationFn: () => read(api.POST('/api/subscriptions/{name}/sync', {
      params: { path: { name } },
      body: { subscriptionId: id.trim() || row?.subscriptionId || '', version: row?.version ?? 0, eventId: event.trim() || null },
    })),
    onSuccess: () => { setEvent(''); setId('') },
    onSettled: refresh,
  })
  const confirm = useMutation({
    mutationFn: () => read(api.POST('/api/subscriptions/{name}/confirm', {
      params: { path: { name } },
      body: { version: row!.version, policyRevision: current!.revision, plan: target! },
    })),
    onSettled: refresh,
  })
  if (!data?.configured || error) return null
  const busy = sync.isPending || confirm.isPending
  const after = catalogue?.filter(m => m.available && (current?.overrides?.[m.key] ?? m.includedIn.includes(target ?? '')))
    .map(m => m.key) ?? []
  const before = current?.modules ?? []
  const removed = before.filter(key => !after.includes(key))
  const added = after.filter(key => !before.includes(key))
  const conflict = after.includes('ai-triage') && !after.includes('ai-review')
  return <fieldset className="space-y-2 rounded border p-3">
    <legend>Stripe · {data.live ? 'Live' : 'Test'}</legend>
    {row && <p>{row.subscriptionId} · {row.state} · {row.plan} · Valid until {date(row.until)} UTC</p>}
    <form className="flex flex-wrap items-end gap-3" onSubmit={e => { e.preventDefault(); sync.mutate() }}>
      {(!row || row.state === 'Expired') && <label>Subscription ID
        <input required={!row} className="block rounded border p-2" placeholder="sub_…" value={id}
          onChange={e => { setId(e.target.value); setEvent('') }} />
      </label>}
      {row && !id && <label>Subscription event ID (optional)
        <input className="block rounded border p-2" placeholder="evt_…" value={event} onChange={e => setEvent(e.target.value)} />
      </label>}
      <Button disabled={busy}>{id || !row ? 'Link subscription' : event ? 'Import event' : 'Refresh from Stripe'}</Button>
    </form>
    {sync.error && <p role="alert">{sync.error.message}</p>}
    {sync.isSuccess && <p role="status">Request processed. Replayed events leave the record unchanged.</p>}
    {row?.state === 'Grace' && <p>Access remains unchanged through the grace period ending {date(row.graceEnd)} UTC.</p>}
    {current && target && target !== current.plan && catalogue && <>
      <p className="font-medium">Preview · {current.plan} → {target}</p>
      <p>Enable: {added.join(', ') || 'none'} · Disable: {removed.join(', ') || 'none'}</p>
      <p>Uses the published policy. Overrides and tenant data are retained.</p>
      {conflict && <p role="alert">Resolve the AI triage and review overrides before confirming.</p>}
      <Button type="button" disabled={busy || conflict || company.policy?.appliedRevision !== current.revision}
        onClick={() => confirm.mutate()}>Confirm change to {target}</Button>
    </>}
    {confirm.error && <p role="alert">{confirm.error.message}</p>}
    {confirm.isSuccess && <p role="status">Change requested. Check the applied policy revision.</p>}
    {row?.previous && <p>Last confirmation · {row.previous.plan} → {row.previous.requestedPlan} · Previous modules: {row.previous.modules.join(', ') || 'none'}</p>}
  </fieldset>
}
