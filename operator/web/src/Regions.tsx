import { createContext, useContext, type ReactNode } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import type { components } from '@/api/schema'
import { api, read } from '@/api/client'
import { Button } from '@/components/button'

type Placement = components['schemas']['VerifiedRegions']
const Settings = createContext<components['schemas']['RegionalSettings'] | null>(null)

export function RegionPanel({ owner, children }: { owner: boolean; children: ReactNode }) {
  const client = useQueryClient()
  const { data, error } = useQuery({
    queryKey: ['regions'], queryFn: () => read(api.GET('/api/regions')), refetchInterval: 30000, retry: false,
  })
  const download = useMutation({
    mutationFn: () => read(api.POST('/api/regions/export')),
    onSuccess: signed => {
      const url = URL.createObjectURL(new Blob([JSON.stringify(signed)], { type: 'application/json' }))
      const link = document.createElement('a')
      link.href = url
      link.download = signed.snapshot.region + '.json'
      link.click()
      setTimeout(() => URL.revokeObjectURL(url), 1000)
    },
  })
  const upload = useMutation({
    mutationFn: async (file: File) => {
      if (file.size > 1048576) throw new Error('Regional snapshots must be at most 1 MiB.')
      return read(api.POST('/api/regions/import', { body: JSON.parse(await file.text()) }))
    },
    onSuccess: () => client.invalidateQueries({ queryKey: ['regions'] }),
  })
  const config = data?.settings
  return <Settings.Provider value={config ?? null}>
    {error && <p role="alert" className="px-8">Regional settings unavailable. Refresh before editing placement.</p>}
    {config && <section className="mx-auto max-w-6xl space-y-3 px-8 py-4 text-sm">
      <h2 className="font-semibold">Regional snapshots · Local cluster {config.region}</h2>
      <p>Manual observations expire after {config.maxAgeMinutes} minutes. No automatic failover.</p>
      {owner && <div className="flex flex-wrap items-center gap-4">
        <Button type="button" disabled={download.isPending} onClick={() => download.mutate()}>Export signed snapshot</Button>
        <label>Import peer snapshot <input type="file" accept=".json" disabled={upload.isPending} onChange={e => {
          const file = e.target.files?.[0]
          if (file) upload.mutate(file)
          e.target.value = ''
        }} /></label>
        {upload.isSuccess && <span role="status">Snapshot imported.</span>}
        {upload.error && <span role="alert">Cannot import snapshot. Check the file, signature and observation time.</span>}
        {download.error && <span role="alert">{download.error.message}</span>}
      </div>}
      {data.observations.map(peer => <details className="rounded border p-2" key={peer.region}>
        <summary className="cursor-pointer">{peer.region} · {peer.status} · {peer.observedAt
          ? new Date(peer.observedAt).toUTCString() : 'No verified observation'} · {peer.installations.length} installations</summary>
        {peer.installations.map(item => <p key={peer.region + '/' + item.uid} className="break-all py-1">
          {item.slug} · {item.uid} · Last observed health: {item.health}
        </p>)}
      </details>)}
    </section>}
    {children}
  </Settings.Provider>
}

export function PlacementFields({ value, change, children }: {
  value?: Placement | null; change: (placement: Placement) => void; children?: ReactNode
}) {
  const settings = useContext(Settings)
  if (!settings) return <>{children}</>
  const choices = { hosting: [settings.hosting], backup: settings.backup, aiProcessing: settings.aiProcessing }
  const labels = { hosting: 'Hosting', backup: 'Backup', aiProcessing: 'AI processing' }
  return <div className="flex w-full flex-wrap gap-3">
    <p className="w-full">{settings.region} · {children ? 'Confirm verified locations. This does not move data.' : 'Initial plan · ' + settings.initialPlan}</p>
    {(['hosting', 'backup', 'aiProcessing'] as const).map(key =>
      <label key={key}>{labels[key]}
        <select required className="block rounded border p-2" value={choices[key].includes(value?.[key] ?? '') ? value?.[key] ?? '' : ''}
          onChange={event => change({ ...value, [key]: event.target.value })}>
          <option value="">Select location</option>
          {choices[key].map(item => <option key={item}>{item}</option>)}
        </select>
      </label>)}
  </div>
}
