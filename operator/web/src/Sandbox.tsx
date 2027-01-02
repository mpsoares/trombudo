import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import type { components } from '@/api/schema'
import { api, read } from '@/api/client'
import { Button } from '@/components/button'

type Command = Omit<components['schemas']['SandboxAction'], 'version'>
type Region = components['schemas']['SandboxRegion']
const date = (value: string) => new Date(value).toUTCString()
const queryKey = ['developer-sandbox']
const card = 'space-y-4 rounded-xl border bg-background p-5 shadow-sm'
const controls = 'flex flex-wrap items-center gap-2'

function Placement({ region, names, run }: {
  region: Region; names: string[]; run: (command: Command) => void
}) {
  const [placement, setPlacement] = useState(region.placement)
  const fields = { hosting: 'Hosting', backup: 'Backup', aiProcessing: 'AI processing' } as const
  return <div className="space-y-3">
    {(Object.keys(fields) as (keyof typeof fields)[]).map(key =>
      <label key={key} className="flex items-center justify-between gap-2">{fields[key]}
        <select className="rounded border bg-background p-2" value={placement[key] ?? ''}
          onChange={event => setPlacement({ ...placement, [key]: event.target.value })}>
          {names.map(name => <option key={name}>{name}</option>)}
        </select>
      </label>)}
    <Button disabled={region.offline} variant="outline" onClick={() => run({ action: 'place', region: region.name, placement })}>
      Apply placement
    </Button>
    <p className="text-xs text-muted-foreground">Saved · {region.placement.hosting} / {region.placement.backup} / {region.placement.aiProcessing}</p>
  </div>
}

export function Sandbox() {
  const client = useQueryClient()
  const [plan, setPlan] = useState('Enterprise')
  const [notice, setNotice] = useState('')
  const [failure, setFailure] = useState('')
  const { data, error, refetch } = useQuery({ queryKey, queryFn: () => read(api.GET('/api/sandbox')), retry: false })
  const command = useMutation({
    mutationFn: (input: Command) => read(api.POST('/api/sandbox', { body: { ...input, version: data!.version } })),
    onMutate: () => { setNotice(''); setFailure('') },
    onSuccess: (next, input) => {
      client.setQueryData(queryKey, next)
      if (input.action === 'reset') setPlan('Enterprise')
      setNotice(input.action === 'reset' ? 'Demo reset. Previous signatures are no longer valid.' : 'Demo updated · ' + input.action)
    },
    onError: err => { setFailure(err.message); void refetch() },
  })
  const download = useMutation({
    mutationFn: (region: string) => read(api.POST('/api/sandbox/export/{region}', { params: { path: { region } } })),
    onSuccess: file => {
      const url = URL.createObjectURL(new Blob([JSON.stringify(file)], { type: 'application/json' }))
      const link = document.createElement('a')
      link.href = url
      link.download = 'sandbox-' + file.snapshot.region + '.json'
      link.click()
      setTimeout(() => URL.revokeObjectURL(url), 1000)
      setFailure('')
      setNotice('Signed snapshot exported. Import the file to verify it.')
    },
    onError: err => setFailure(err.message),
  })
  if (!data) return <p className="p-8">{error?.message ?? 'Loading demo…'}</p>
  const run = command.mutate
  const row = data.subscription
  const target = row?.proposal
  const changes = target && target !== data.policy.plan
  return <main className="mx-auto max-w-6xl space-y-5 px-6 py-6 text-sm">
    <div className="sticky top-0 z-10 rounded-lg border border-amber-400 bg-amber-50 p-4 text-amber-950 shadow-sm">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div><strong>SANDBOX · Demo data only</strong><p>{date(data.now)}</p></div>
        <div className={controls}>
          {[1, 7, 30].map(days => <Button variant="outline" key={days} disabled={command.isPending}
            onClick={() => run({ action: 'advance', days })}>+{days} {days === 1 ? 'day' : 'days'}</Button>)}
          <Button disabled={command.isPending} onClick={() => {
            if (window.confirm('Reset all demo data and signing keys? Your UAT tenant stays unchanged.')) run({ action: 'reset' })
          }}>Reset demo</Button>
        </div>
      </div>
      {failure || error ? <p role="alert" className="mt-2 font-semibold text-red-800">{failure || error?.message}</p>
        : <p role="status">{notice}</p>}
    </div>
    <fieldset disabled={command.isPending || download.isPending} className="min-w-0 space-y-5">
      <section className={card}>
        <h1 className="text-xl font-semibold">Subscriptions · Demo tenant</h1>
        <p>Applied plan · <strong>{data.policy.plan}</strong> · Revision {data.policy.revision} · Reports override enabled</p>
        <div className={controls}>
          <label>Plan <select className="rounded border bg-background p-2" value={plan} onChange={e => setPlan(e.target.value)}>
            {['Starter', 'Professional', 'Enterprise'].map(name => <option key={name}>{name}</option>)}
          </select></label>
          <Button onClick={() => run({ action: 'trial', plan })}>Start 7-day trial</Button>
          <Button onClick={() => run({ action: 'pay', plan })}>Simulate payment · 30 days</Button>
          <Button variant="outline" disabled={!row} onClick={() => run({ action: 'renew' })}>Renew current subscription</Button>
          <Button variant="outline" disabled={!row || row.state === 'Grace' || row.state === 'Expired'}
            onClick={() => run({ action: 'cancel' })}>Cancel now</Button>
        </div>
        {row ? <>
          <p><strong>{row.plan} · {row.state}</strong> · {row.billingStatus}</p>
          <p>Valid until {date(row.until)} · Grace ends {date(row.graceEnd)}</p>
          {row.state === 'Grace' && <p>Access remains unchanged. Advance past grace to review Starter.</p>}
          <p>Current modules · {data.policy.modules?.join(', ') || 'none'}</p>
          {changes && <>
            <p>Proposed modules · {data.proposedModules?.join(', ') || 'none'}</p>
            <Button onClick={() => run({ action: 'confirm', plan: target })}>Confirm change to {target}</Button>
          </>}
          {row.previous && <p>Last confirmation · {row.previous.plan} → {row.previous.requestedPlan}</p>}
        </> : <p>Start a trial or simulate payment. Plan changes require your confirmation.</p>}
      </section>
      <section className="space-y-3">
        <h2 className="text-xl font-semibold">Regional deployments</h2>
        <p>Hosting and AI must stay local. EU backups can use either European region. US backups stay in East US.
          Try an invalid location to check rejection. Outages never reroute data.</p>
        <div className="grid gap-3 lg:grid-cols-3">
          {data.regions.map(region => {
            const peer = data.observations.find(item => item.region === region.name)
            return <article className={card} key={region.uid}>
              <h3 className="text-base font-semibold">{region.name} · {region.offline ? 'Offline' : 'Online'}</h3>
              <p className="break-all text-xs">acme · {region.uid}</p>
              <Placement region={region} names={data.regions.map(r => r.name)} run={run} />
              <div className={controls}>
                <Button variant="outline" onClick={() => run({ action: 'outage', region: region.name })}>
                  {region.offline ? 'Restore' : 'Simulate outage'}
                </Button>
                <Button disabled={region.offline} onClick={() => download.mutate(region.name)}>Export signed JSON</Button>
              </div>
              <p>Snapshot · <strong>{peer?.status}</strong>{peer?.observedAt && <><br />{date(peer.observedAt)}
                <br />Last health · {peer.installations[0]?.health}</>}</p>
            </article>
          })}
        </div>
        <label className="block rounded-lg border p-4">Import signed demo snapshot · valid for 24 virtual hours
          <input type="file" accept=".json" className="ml-3" onChange={async event => {
            const file = event.target.files?.[0]
            event.target.value = ''
            if (!file) return
            if (file.size > 1048576) return setFailure('Choose a JSON file smaller than 1 MiB.')
            try { run({ action: 'import', import: JSON.parse(await file.text()) }) }
            catch { setFailure('Choose a valid signed JSON file.') }
          }} />
        </label>
      </section>
    </fieldset>
  </main>
}
