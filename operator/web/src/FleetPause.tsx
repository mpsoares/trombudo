import { useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { api, read, type Company } from '@/api/client'
import { Button } from '@/components/button'
import { Dialog } from '@/components/dialog'

export function FleetPause({ companies }: { companies: Company[] }) {
  const client = useQueryClient()
  const [confirm, setConfirm] = useState<Company[]>()
  const [busy, setBusy] = useState(false)
  const [failed, setFailed] = useState<string[]>([])
  const candidates = companies.filter((c) => c.policy?.desired?.budget?.paused === false)
  const unknown = companies.filter((c) => !c.policy || c.state === 'Unreachable')
  const paused = companies.filter((c) => c.policy?.desired?.budget?.paused)
  const pending = paused.filter((c) => c.policy?.appliedRevision !== c.policy?.desired?.revision)
  if (!companies.some((c) => c.policy)) return null

  async function pause(selected: Company[]) {
    setBusy(true)
    setConfirm(undefined)
    setFailed([])
    const failures: string[] = []
    for (const company of selected) {
      const current = company.policy?.desired
      if (!current?.budget || current.budget.paused) continue
      try {
        await read(api.PUT('/api/companies/{name}/policy', {
          params: { path: { name: current.installation } },
          body: { ...current, revision: Number(current.revision) + 1, budget: { ...current.budget, paused: true } },
        }))
      } catch {
        failures.push(company.name)
      }
    }
    setFailed(failures)
    setBusy(false)
    await client.invalidateQueries({ queryKey: ['companies'] })
  }

  return <section className="space-y-2 rounded-md border p-4 text-sm">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <span>BYOK · {candidates.length} unpaused · {paused.length - pending.length} confirmed paused · {pending.length} pending</span>
      <Button variant="outline" disabled={busy || candidates.length === 0} onClick={() => setConfirm(candidates)}>
        {busy ? 'Requesting pauses…' : 'Pause AI across installations'}
      </Button>
    </div>
    {unknown.length > 0 && <p>Policy unavailable: {unknown.map((c) => c.name).join(', ')}</p>}
    {pending.length > 0 && <p>Awaiting confirmation: {pending.map((c) => c.name).join(', ')}</p>}
    {failed.length > 0 && <p role="alert">Last request failed for {failed.join(', ')}. Refresh and retry.</p>}
    {confirm && <Dialog title="Pause new AI calls?" onClose={() => setConfirm(undefined)}>
      <p>Publish a pause for {confirm.map((c) => c.name).join(', ')}. This restarts each Kubernetes backend. Offline installations retain their last applied settings until updated.</p>
      <p>Keep this page open while requests are sent. Resume each installation individually.</p>
      <Button onClick={() => pause(confirm)}>Request {confirm.length} pauses</Button>
      <Button variant="outline" onClick={() => setConfirm(undefined)}>Cancel</Button>
    </Dialog>}
  </section>
}
