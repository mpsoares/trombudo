import { useContext, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { BudgetFields } from '@/AiBudget'
import { ResourceFields } from '@/ResourceFields'
import { SubscriptionEditor } from '@/Subscriptions'
import { PlacementFields } from '@/Regions'
import { Owner } from '@/Access'
import { api, read, type Company } from '@/api/client'
import { Button } from '@/components/button'

export function PolicyEditor({ company }: { company: Company }) {
  const owner = useContext(Owner)
  const client = useQueryClient()
  const name = company.namespace === 'compose' ? 'local' : company.name
  const desired = company.policy?.desired
  const pending = desired && desired.revision !== company.policy?.appliedRevision
  const [label, setLabel] = useState(desired?.displayName ?? company.name)
  const [budget, setBudget] = useState(desired?.budget)
  const [limits, setLimits] = useState(desired?.limits)
  const [locale, setLocale] = useState(desired?.locale)
  const [regions, setRegions] = useState(desired?.regions)
  const defaults = locale ?? { language: 'en-GB', timeZone: 'UTC', currency: 'EUR' }
  const locations = { hosting: 'Hosting', backup: 'Backup', aiProcessing: 'AI processing' } as const
  const keys = Object.keys(locations) as Array<keyof typeof locations>
  const [plan, setPlan] = useState(desired?.plan ?? 'Starter')
  const [overrides, setOverrides] = useState(desired?.overrides ?? {})
  const catalogue = useQuery({ queryKey: ['module-plans'], queryFn: () => read(api.GET('/api/module-plans')) })
  const enabled = (key: string) => overrides[key] ?? catalogue.data?.find((m) => m.key === key)?.includedIn.includes(plan)
  const conflict = enabled('ai-triage') && !enabled('ai-review')
  const changed = !desired || label.trim() !== desired.displayName || plan !== desired.plan || budget !== desired.budget ||
    limits !== desired.limits || locale !== desired.locale || regions !== desired.regions || JSON.stringify(overrides) !== JSON.stringify(desired.overrides ?? {})
  const publish = useMutation({
    mutationFn: (retry: boolean) => read(api.PUT('/api/companies/{name}/policy', {
      params: { path: { name } },
      body: retry && desired ? desired : {
        plan, overrides, budget, locale, regions, limits,
        schemaVersion: 1, installation: name, revision: Number(desired?.revision ?? 0) + 1, displayName: label.trim(),
      },
    })),
    onSuccess: () => client.invalidateQueries({ queryKey: ['companies'] }),
  })

  return (
    <details className="space-y-2 text-sm sm:col-span-3">
      <summary className="cursor-pointer">Tenant settings · Desired {desired?.revision ?? '—'} · Applied {company.policy?.appliedRevision ?? '—'}</summary>
      <p>Published regions · {keys.map(key => `${locations[key]}: ${desired?.regions?.[key] ? 'Verified · ' + desired.regions[key] : 'Unknown'}`).join(' / ')}</p>
      {!owner && <ResourceFields value={desired?.limits} usage={company.policy?.usage} storage={company.policy?.storageRequest} />}
      {owner && <SubscriptionEditor company={company} catalogue={catalogue.data} />}
      {owner ? (
        <form className="flex flex-wrap items-end gap-3" onSubmit={(event) => {
          event.preventDefault()
          publish.mutate(false)
        }}>
          <label>Display name<input required maxLength={80} className="mt-1 block rounded border p-2" value={label} onChange={(e) => setLabel(e.target.value)} /></label>
          <label>Cloud plan<select className="mt-1 block rounded border p-2" value={plan} onChange={(e) => setPlan(e.target.value)}>
            {['Starter', 'Professional', 'Enterprise'].map((value) => <option key={value}>{value}</option>)}
          </select></label>
          <p className="w-full">Dependency scanning, active scanning and licenses are included in every plan.</p>
          {catalogue.error && <p role="alert">Cannot load the module catalogue.</p>}
          <table className="w-full text-left">
            <thead><tr><th>Module</th><th>Plan</th><th>Tenant override</th><th>After publication</th></tr></thead>
            <tbody>{catalogue.data?.map((m) => (
              <tr key={m.key} className="border-t">
                <td>{m.label}</td><td>{m.includedIn.includes(plan) ? 'Included' : 'Off'}</td>
                <td><select disabled={!m.available} aria-label={m.label} className="my-1 rounded border p-1"
                  value={String(overrides[m.key] ?? 'inherit')} onChange={(e) => {
                    const next = { ...overrides }
                    if (e.target.value === 'inherit') delete next[m.key]
                    else next[m.key] = e.target.value === 'true'
                    setOverrides(next)
                  }}>
                  <option value="inherit">Use plan</option><option value="true">On</option><option value="false">Off</option>
                </select></td>
                <td>{!m.available ? 'Unavailable' : enabled(m.key) ? 'On' : 'Off'}</td>
              </tr>
            ))}</tbody>
          </table>
          <fieldset className="flex w-full flex-wrap gap-3 rounded border p-3">
            <legend>Regional defaults</legend>
            <label>Language <select value={defaults.language} onChange={e => setLocale({ ...defaults, language: e.target.value })}>
              <option value="en-GB">English (UK)</option><option value="pt-PT">Português (Portugal)</option>
            </select></label>
            <label>IANA time zone <input required className="rounded border p-1" placeholder="Europe/Lisbon"
              value={defaults.timeZone} onChange={e => setLocale({ ...defaults, timeZone: e.target.value })} /></label>
            <label>Display currency <select value={defaults.currency} onChange={e => setLocale({ ...defaults, currency: e.target.value })}>
              {['EUR', 'GBP', 'USD'].map(code => <option key={code}>{code}</option>)}
            </select></label>
            <PlacementFields value={regions} change={setRegions}>
            <p className="w-full">Enter only regions you have verified with each provider. Leave unknown locations blank. These labels do not move data or change billing.</p>
            {keys.map(key => <label key={key}>{locations[key]} <input className="block rounded border p-1" maxLength={64}
              placeholder="Unknown" value={regions?.[key] ?? ''} onChange={e => setRegions({ ...regions, [key]: e.target.value || null })} /></label>)}
            </PlacementFields>
          </fieldset>
          <ResourceFields value={limits} usage={company.policy?.usage} change={setLimits} storage={company.policy?.storageRequest} />
          <BudgetFields value={budget} change={setBudget} />
          {conflict && <p role="alert">AI triage requires AI PR review.</p>}
          <Button type="submit" disabled={publish.isPending || !label.trim() || !changed || !catalogue.data || !!conflict}>Publish settings</Button>
          {pending && <Button type="button" variant="outline" disabled={publish.isPending} onClick={() => publish.mutate(true)}>Retry revision {desired.revision}</Button>}
        </form>
      ) : <p>{desired ? [desired.displayName, desired.plan, desired.modules?.join(', ')].join(' · ') : 'No settings published.'}</p>}
      {pending && <p>Waiting for the portal to confirm the revision.</p>}
      {publish.error && <p role="alert">{publish.error.message}</p>}
      {publish.isSuccess && <p role="status">Publication request accepted. Check the applied revision after refresh.</p>}
    </details>
  )
}
