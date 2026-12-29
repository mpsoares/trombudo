import { useState } from 'react'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { AlarmClock, CheckCircle2, ClockAlert, TimerOff } from 'lucide-react'
import type { components } from '@/api/schema'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { formatDateOnly, formatDateTime, formatDurationHours } from '@/lib/format'
import { Link } from '@/lib/router'
import { ProjectLookupError, useProjectOptions } from '@/lib/use-project-options'

type Status = components['schemas']['SlaStatus']
type Day = components['schemas']['SlaDay']
const series = [
  { key: 'breached', status: 'Breached', title: 'Outside SLA', icon: ClockAlert, color: 'bg-red-600', ink: 'text-red-700' },
  { key: 'atRisk', status: 'AtRisk', title: 'Approaching SLA', icon: AlarmClock, color: 'bg-amber-400', ink: 'text-amber-700' },
  { key: 'fixedWithinSla', status: 'FixedWithinSla', title: 'Fixed within SLA', icon: CheckCircle2, color: 'bg-emerald-600', ink: 'text-emerald-700' },
  { key: 'fixedAfterSla', status: 'FixedAfterSla', title: 'Fixed after SLA', icon: TimerOff, color: 'bg-rose-900', ink: 'text-rose-900' },
] as const
const openStates = [
  { key: 'onTrack', status: 'OnTrack', title: 'On track' },
  { key: 'paused', status: 'Paused', title: 'Paused' },
  { key: 'noSla', status: 'NotApplicable', title: 'No SLA' },
] as const
const outcomes = [...series, ...openStates]
const conditions = ['Kev', 'Critical', 'High', 'Medium', 'Low'] as const
const today = () => new Date().toISOString().slice(0, 10)

function Trend({ days, choose }: { days: Day[]; choose: (status: Status, day: string) => void }) {
  const peak = Math.max(0, ...days.map(d => series.reduce((sum, s) => sum + Number(d[s.key]), 0)))
  if (!peak) return <p className="rounded-md bg-muted/50 p-5 text-sm text-muted-foreground">
    {days.length ? 'No SLA warnings, breaches or classified fixes in this period.' : 'No recorded history in this period.'}
  </p>
  return (
    <div className="overflow-x-auto">
      <div className="flex h-48 items-end gap-1 border-b bg-muted/20 px-2 pt-2" style={{ minWidth: days.length * 12 }}>
        {days.map((d, i) => <div key={d.day} className="flex h-full flex-1 flex-col-reverse items-center">
          {series.map(s => {
            const count = Number(d[s.key])
            if (!count) return null
            const label = d.day + ' · ' + s.title + ' · ' + count
            return <button key={s.key} title={label} aria-label={label} onClick={() => choose(s.status, d.day)}
              className={'min-h-1 w-full max-w-16 rounded-sm hover:opacity-70 ' + s.color}
              style={{ height: (count / peak * 100) + '%' }} />
          })}
          {(days.length <= 8 || i % 7 === 0) && <span className="text-[11px] text-muted-foreground">
            {series.reduce((sum, s) => sum + Number(d[s.key]), 0) || ''}
          </span>}
        </div>)}
      </div>
      <div className="mt-1 flex justify-between text-xs text-muted-foreground" style={{ minWidth: days.length * 12 }}>
        <span>{days[0].day}</span>{days.length > 1 && <span>{days[days.length - 1].day}</span>}
      </div>
    </div>
  )
}

export function SlaPage() {
  const projects = useProjectOptions()
  const [range, setRange] = useState('30d')
  const [from, setFrom] = useState(() => new Date(Date.now() - 29 * 86400000).toISOString().slice(0, 10))
  const [to, setTo] = useState(today)
  const [scope, setScope] = useState('all')
  const [search, setSearch] = useState('')
  const [selected, setSelected] = useState<string[]>([])
  const [status, setStatus] = useState<Status>()
  const [day, setDay] = useState<string>()
  const [page, setPage] = useState(1)
  const project = projects.data?.find(p => p.slug === search)
  const custom = range === 'custom'
  const invalid = custom && (!from || !to || from > to || to > today())
  const params = {
    range, from: custom ? from : undefined, to: custom ? to : undefined, issueScope: scope,
    severity: selected.join(',') || undefined, projectId: project?.id, status, day, page,
  }
  const query = useQuery({
    queryKey: ['sla-metrics', params], placeholderData: keepPreviousData,
    enabled: !invalid && (!search || !!project),
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/sla/metrics', { params: { query: params } })
      if (!data) throw new Error(extractErrorMessage(error, 'Could not load SLA history'))
      return data
    },
  })
  const choose = (next?: Status, date?: string) => { setStatus(next); setDay(date); setPage(1) }
  const data = invalid || (search && !project) ? undefined : query.data
  const label = outcomes.find(s => s.status === status)?.title ?? 'Warnings, breaches and classified fixes'
  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-2 text-sm text-muted-foreground">
        <p>Open issues at period end and fixes confirmed by scans during the period. Dates use UTC.</p>
        <Link to="/settings/sla" className="text-primary hover:underline">SLA policies →</Link>
      </div>
      <div data-tour="sla.filters" className="space-y-3 rounded-xl border bg-card p-4">
        <div className="flex flex-wrap items-end gap-3 text-sm">
          <label>Period<Select value={range} onChange={e => { setRange(e.target.value); choose() }}>
            {[30, 90, 180, 365].map(n => <option key={n} value={n + 'd'}>Last {n} days</option>)}
            <option value="custom">Custom dates</option>
          </Select></label>
          {custom && <>
            <label>From<Input type="date" max={to} value={from} onChange={e => { setFrom(e.target.value); choose() }} /></label>
            <label>To<Input type="date" min={from} max={today()} value={to} onChange={e => { setTo(e.target.value); choose() }} /></label>
          </>}
          <label>Issue scope<Select value={scope} onChange={e => { setScope(e.target.value); choose() }}>
            <option value="all">New and existing</option><option value="new">New only</option>
          </Select></label>
          <label className="min-w-48 flex-1">Project<Input type="search" placeholder="All projects" list="sla-projects"
            value={search} onChange={e => { setSearch(e.target.value); choose() }} /></label>
          <datalist id="sla-projects">{projects.data?.map(p => <option key={p.id} value={p.slug}>{p.name}</option>)}</datalist>
        </div>
        <div className="flex flex-wrap gap-2">
          {conditions.map(c => <Button key={c} size="sm" variant={selected.includes(c) ? 'default' : 'outline'}
            aria-pressed={selected.includes(c)} onClick={() => {
              setSelected(selected.includes(c) ? selected.filter(v => v !== c) : [...selected, c]); choose()
            }}>{c === 'Kev' ? 'KEV' : c}</Button>)}
          <Button size="sm" variant="ghost" onClick={() => {
            setSelected([]); setScope('all'); setSearch(''); setRange('30d'); choose()
          }}>Reset filters</Button>
        </div>
        {invalid && <p role="alert">Choose a valid date range ending today or earlier.</p>}
        {search && !project && <p>Select a matching project or clear the search.</p>}
        <ProjectLookupError query={projects} />
      </div>
      {query.isLoading && <p>Loading SLA history…</p>}
      {query.error && <p role="alert" className="text-destructive">{query.error.message}</p>}
      {data && <div className={'space-y-5 ' + (query.isPlaceholderData ? 'opacity-60' : '')} aria-busy={query.isFetching}>
        <div data-tour="sla.outcomes" className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          {series.map(s => <button key={s.key} aria-pressed={status === s.status && !day}
            onClick={() => choose(status === s.status && !day ? undefined : s.status)}
            className={'rounded-xl border bg-card p-4 text-left shadow-sm hover:border-primary ' +
              (status === s.status && !day ? 'ring-2 ring-primary' : '')}>
            <span className="flex items-center justify-between gap-2 text-sm font-medium">{s.title}<s.icon className={'h-5 w-5 ' + s.ink} /></span>
            <span className={'mt-2 block text-3xl font-semibold tabular-nums ' + s.ink}>{data.summary[s.key]}</span>
          </button>)}
        </div>
        <p className="text-xs text-muted-foreground">
          Excludes {Number(data.excludedNonProduction ?? 0)} open findings used only by test or dev-only components.
        </p>
        <div data-tour="sla.open" className="flex flex-wrap items-center gap-2 text-sm">
          <span className="mr-1 font-medium">
            {Number(data.onTrack) + Number(data.paused) + Number(data.noSla) +
              Number(data.summary.breached) + Number(data.summary.atRisk)} unresolved at period end
          </span>
          {openStates.map(s => <Button key={s.key} size="sm" variant={status === s.status ? 'default' : 'outline'}
            aria-pressed={status === s.status} onClick={() => choose(status === s.status ? undefined : s.status)}>
            {s.title} · {data[s.key]}
          </Button>)}
        </div>
        <Card data-tour="sla.daily">
          <CardHeader>
            <CardTitle className="flex flex-wrap justify-between gap-2">
              Daily SLA outcomes
              <span className="text-sm font-normal">Mean time to resolve <strong>{formatDurationHours(data.summary.mttrHours)}</strong> · {data.summary.resolvedCount} confirmed fixes</span>
            </CardTitle>
            <p className="text-sm text-muted-foreground">Select a bar segment to see the findings. Open counts are daily snapshots. Fixes count once.</p>
            {data.historyFrom && data.historyFrom > data.from && <p className="text-sm text-muted-foreground">Recorded history starts {formatDateOnly(data.historyFrom.slice(0, 10))}. Earlier dates are unavailable.</p>}
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="flex flex-wrap gap-4 text-xs">{series.map(s => <span className="flex items-center gap-1.5" key={s.key}>
              <span className={'h-2.5 w-2.5 rounded-sm ' + s.color} />{s.title}</span>)}</div>
            <Trend days={data.days} choose={choose} />
          </CardContent>
        </Card>
        <Card data-tour="sla.details">
          <CardHeader><CardTitle className="flex flex-wrap items-center justify-between gap-2">
            {label} {day && ' · ' + day} · {data.totalCount}
            {(day || status) && <Button variant="outline" size="sm" onClick={() => choose()}>Clear selection</Button>}
          </CardTitle></CardHeader>
          <CardContent>
            {data.items.length ? <Table>
              <TableHeader><TableRow>{['Project', 'Finding', 'Severity', 'Outcome', 'Due', 'Resolved'].map(h => <TableHead key={h}>{h}</TableHead>)}</TableRow></TableHeader>
              <TableBody>{data.items.map(item => <TableRow key={item.findingId + item.sla.episodeOpenedAt}>
                <TableCell><Link className="hover:underline" to={'/projects/' + item.projectId}>{item.project}</Link></TableCell>
                <TableCell>{item.advisory}<div className="text-xs text-muted-foreground">{item.package}</div></TableCell>
                <TableCell>{item.isKev && 'KEV · '}{item.severity}</TableCell>
                <TableCell>{outcomes.find(s => item.sla.status === s.status)?.title}</TableCell>
                <TableCell>{formatDateTime(item.sla.dueAt)}</TableCell>
                <TableCell>{formatDateTime(item.sla.resolvedAt)}</TableCell>
              </TableRow>)}</TableBody>
            </Table> : <p className="text-sm text-muted-foreground">No matching findings.</p>}
            {Number(data.totalCount) > 50 && <div className="mt-3 flex items-center justify-end gap-2 text-sm">
              <Button variant="outline" disabled={page === 1} onClick={() => setPage(page - 1)}>Previous</Button>
              Page {page} of {Math.ceil(Number(data.totalCount) / 50)}
              <Button variant="outline" disabled={page * 50 >= Number(data.totalCount)} onClick={() => setPage(page + 1)}>Next</Button>
            </div>}
          </CardContent>
        </Card>
      </div>}
    </div>
  )
}
