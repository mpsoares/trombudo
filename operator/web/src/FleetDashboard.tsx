import { useEffect, useState } from 'react'
import type { Company } from '@/api/client'
import { groups, matches, stale, summarize, type FleetFilter } from './fleet'

const marks = {
  All: 'bg-slate-600', Running: 'bg-emerald-600', Attention: 'bg-amber-500',
  Suspended: 'bg-slate-400', Unavailable: 'bg-rose-600',
}

export function Observation({ at, failed }: { at: number; failed: boolean }) {
  const [now, setNow] = useState(Date.now)
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 5000)
    return () => clearInterval(timer)
  }, [])
  if (!at) return null
  const old = stale(at, failed, now)
  return <span className={old ? 'font-medium text-amber-800' : 'text-muted-foreground'}>
    {old ? 'Stale · last success' : 'Updated'} <time dateTime={new Date(at).toISOString()}>{new Date(at).toLocaleString()}</time>
  </span>
}

export function FleetDashboard({ companies, filter, select, version, history }: {
  companies: Company[]
  filter: FleetFilter
  select: (next: FleetFilter) => void
  version?: string
  history: boolean
}) {
  const totals = summarize(companies)
  const backups = companies.filter((c) => matches(c, 'Failed operations') && c.lastOperation?.action === 'Backup')
  const healthFilters = ['All', ...groups] as const
  const active = 'border-slate-800 bg-slate-50 ring-1 ring-slate-800'
  return <section aria-label="Fleet overview" className="space-y-4">
    <div className="grid grid-cols-2 gap-2 sm:grid-cols-5 sm:gap-3">
      {healthFilters.map((key) => (
        <button key={key} type="button" aria-pressed={filter === key} onClick={() => select(key)}
          className={`cursor-pointer rounded-lg border p-4 text-left hover:bg-muted ${filter === key ? active : ''}`}>
          <span className="flex items-center gap-2 text-sm"><span className={`size-2 rounded-full ${marks[key]}`} />{key === 'All' ? 'All companies' : key}</span>
          <strong className="mt-2 block text-3xl font-semibold tabular-nums">{totals[key]}</strong>
        </button>
      ))}
    </div>
    <div className="flex h-2 overflow-hidden rounded-full bg-muted" aria-hidden="true">
      {groups.map((key) => totals[key] > 0 && <svg key={key} className={marks[key]} height="8" width={(100 * totals[key] / companies.length) + '%'} />)}
    </div>
    <div className="flex flex-wrap items-center gap-3 text-sm">
      {version && <button className="cursor-pointer rounded border px-3 py-1 aria-pressed:bg-secondary" aria-pressed={filter === 'Updates'} onClick={() => select('Updates')}>
        {totals.Updates} behind {version}
      </button>}
      {history && <button className="cursor-pointer rounded border px-3 py-1 aria-pressed:bg-secondary" aria-pressed={filter === 'Failed operations'} onClick={() => select('Failed operations')}>
        {totals['Failed operations']} failed or interrupted last operations
      </button>}
      {filter !== 'All' && <button className="cursor-pointer underline" onClick={() => select('All')}>Clear filter</button>}
    </div>
    {history && backups.length > 0 && <p role="status" className="rounded border border-amber-300 bg-amber-50 p-3 text-sm">
      Last backup operation failed or was interrupted for {backups.map((c) => c.name).join(', ')}.
    </p>}
  </section>
}
