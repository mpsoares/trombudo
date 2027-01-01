import { useContext, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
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
  const publish = useMutation({
    mutationFn: (retry: boolean) => read(api.PUT('/api/companies/{name}/policy', {
      params: { path: { name } },
      body: retry && desired ? desired : {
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
          <Button type="submit" disabled={publish.isPending || !label.trim() || label.trim() === desired?.displayName}>Publish settings</Button>
          {pending && <Button type="button" variant="outline" disabled={publish.isPending} onClick={() => publish.mutate(true)}>Retry revision {desired.revision}</Button>}
        </form>
      ) : <p>{desired?.displayName ?? 'No settings published.'}</p>}
      {pending && <p>Waiting for the portal to confirm the revision.</p>}
      {publish.error && <p role="alert">{publish.error.message}</p>}
      {publish.isSuccess && <p role="status">Publication request accepted. Check the applied revision after refresh.</p>}
    </details>
  )
}
