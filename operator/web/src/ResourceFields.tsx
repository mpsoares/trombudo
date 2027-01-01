import type { components } from '@/api/schema'

type Limits = components['schemas']['ResourceLimits']
type Usage = components['schemas']['ResourceUsage']

const fields = [
  ['backendCpuMillicores', 'Backend CPU (millicores)', 1, 2147483647],
  ['backendMemoryMiB', 'Backend memory (MiB)', 1, 2147483647],
  ['projects', 'Projects', 0, 2147483647],
  ['activeUsers', 'Active users', 1, 2147483647],
  ['integrations', 'Enabled integrations', 0, 2147483647],
  ['monthlyUploads', 'Uploads per UTC month', 0, 2147483647],
  ['concurrentUploads', 'Simultaneous uploads', 1, 256],
  ['activeScanMinutes', 'Minimum active scan interval (min)', 1, 43200],
  ['retentionDays', 'Retention preview (days)', 1, 3650],
] as const

export function ResourceFields({ value, usage, change, storage }: {
  value?: Limits | null
  usage?: Usage | null
  change?: (value: Limits) => void
  storage?: string | null
}) {
  return <fieldset className="w-full space-y-2 rounded border p-3">
    <legend>{change ? 'Quota preview' : 'Published quotas'}</legend>
    <p>{usage ? `${usage.month} UTC · ${usage.rejectedSinceStart} rejected since portal restart` : 'Usage unavailable. Check the private reader configuration and portal health.'}</p>
    <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
      {fields.map(([key, title, min, max]) => {
        if (!storage && (key === 'backendCpuMillicores' || key === 'backendMemoryMiB')) return null
        const used = key === 'projects' || key === 'activeUsers' || key === 'integrations' || key === 'monthlyUploads'
          ? usage?.[key] : undefined
        const limit = value?.[key]
        return <label key={key} className="grid gap-1">{title}
          {change ? <input className="rounded border p-1" type="number" placeholder="No limit" min={min} max={max}
            value={limit ?? ''} onChange={event => change({ ...value, [key]: event.target.value === '' ? null : Number(event.target.value) })} />
            : <strong>{limit ?? 'No limit'}</strong>}
          {key === 'retentionDays' && limit != null && Number(limit) > 0 && Number(limit) <= max &&
            <span>Preview cutoff: {new Date(Date.now() - Number(limit) * 86400000).toISOString().slice(0, 10)} UTC</span>}
          {used != null && <span>In use: {used}
            {limit != null && Number(used) >= Number(limit) && <strong className="text-amber-700">
              {Number(used) > Number(limit) ? ' · Over limit' : ' · At limit'} · Growth blocked
            </strong>}
          </span>}
        </label>
      })}
    </div>
    <p>Existing data remains readable. Retention is a preview only and does not change cleanup.</p>
    <p>{storage ? `Kubernetes · Portal storage request: ${storage}. Storage resizing is unavailable. Blank CPU and memory fields inherit chart limits.` : 'Runtime resizing is unavailable in Compose and older portal charts. CPU, memory and storage remain managed by the deployment.'}</p>
  </fieldset>
}
