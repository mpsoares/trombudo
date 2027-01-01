import { useContext, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { BudgetFields } from '@/AiBudget'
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
  const [plan, setPlan] = useState(desired?.plan ?? 'Starter')
  const [overrides, setOverrides] = useState(desired?.overrides ?? {})
  const catalogue = useQuery({ queryKey: ['module-plans'], queryFn: () => read(api.GET('/api/module-plans')) })
  const enabled = (key: string) => overrides[key] ?? catalogue.data?.find((m) => m.key === key)?.includedIn.includes(plan)
  const conflict = enabled('ai-triage') && !enabled('ai-review')
  const changed = !desired || label.trim() !== desired.displayName || plan !== desired.plan || budget !== desired.budget ||
    JSON.stringify(overrides) !== JSON.stringify(desired.overrides ?? {})
  const publish = useMutation({
    mutationFn: (retry: boolean) => read(api.PUT('/api/companies/{name}/policy', {
      params: { path: { name } },
      body: retry && desired ? desired : {
        plan, overrides, budget,
        schemaVersion: 1, installation: name, revision: Number(desired?.revision ?? 0) + 1, displayName: label.trim(),
      },
    })),
    onSuccess: () => client.invalidateQueries({ queryKey: ['companies'] }),
  })

  return (
    <details className="space-y-2 text-sm sm:col-span-3">
      <summary className="cursor-pointer">Tenant settings · Desired {desired?.revision ?? '—'} · Applied {company.policy?.appliedRevision ?? '—'}</summary>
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
