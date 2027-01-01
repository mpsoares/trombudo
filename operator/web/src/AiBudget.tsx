import { useQuery } from '@tanstack/react-query'
import type { components } from '@/api/schema'
import { Observation } from '@/FleetDashboard'
import { api, read } from '@/api/client'
import { Button } from '@/components/button'

type Budget = components['schemas']['AiBudget']
const price = { model: '', input: 0, cached: 0, output: 0 }
const month = () => new Date().toISOString().slice(0, 7)

export function BudgetFields({ value, change }: { value?: Budget | null; change: (next: Budget) => void }) {
  if (!value) return (
    <div className="w-full space-y-2">
      <p>BYOK calls are blocked until a monthly allocation and model prices are published.</p>
      <Button type="button" variant="outline" onClick={() => change({
        month: month(), paused: true, reviewTokens: 0, reviewEur: 0, fixTokens: 0, fixEur: 0, prices: [price],
      })}>Set BYOK budget</Button>
    </div>
  )
  const inputStyle = 'mt-1 block w-full rounded border p-2'
  return <fieldset className="w-full space-y-3 rounded border p-4">
    <legend className="px-2 font-semibold">BYOK · Estimated costs in EUR</legend>
    <div className="flex flex-wrap items-center gap-4">
      <label>UTC month<input className={inputStyle} type="month" required value={value.month}
        onChange={(e) => change({ ...value, month: e.target.value })} /></label>
      <label><input type="checkbox" checked={value.paused}
        onChange={(e) => change({ ...value, paused: e.target.checked })} /> Pause provider calls</label>
    </div>
    <div className="grid gap-3 sm:grid-cols-4">
      {(['reviewTokens', 'reviewEur', 'fixTokens', 'fixEur'] as const).map((key, index) =>
        <label key={key}>{['Review tokens', 'Review EUR', 'Fix tokens', 'Fix EUR'][index]}
          <input required className={inputStyle} type="number" min="0" step={key.endsWith('Eur') ? '0.01' : '1'} value={value[key]}
            onChange={(e) => change({ ...value, [key]: e.target.value })} />
        </label>)}
    </div>
    <p>Only listed models can run. Enter EUR per million tokens. Cached input cannot exceed regular input.</p>
    {value.prices.map((row, i) => <div key={i} className="grid items-end gap-2 sm:grid-cols-5">
      {(['model', 'input', 'cached', 'output'] as const).map((key, n) =>
        <label key={key}>{['Exact model ID', 'Input', 'Cached input', 'Output'][n]}
          <input className={inputStyle} required type={key === 'model' ? 'text' : 'number'} step="any"
            min={key === 'cached' ? '0' : '0.000001'} value={row[key]} onChange={(e) =>
              change({ ...value, prices: value.prices.map((p, index) => i === index ? { ...p, [key]: e.target.value } : p) })} />
        </label>)}
      <Button type="button" variant="outline" disabled={value.prices.length === 1}
        onClick={() => change({ ...value, prices: value.prices.filter((_, n) => n !== i) })}>Remove</Button>
    </div>)}
    <Button type="button" variant="outline" disabled={value.prices.length >= 32}
      onClick={() => change({ ...value, prices: [...value.prices, price] })}>Add model</Button>
    <p>Publishing reserves each workload's highest allocation until month end. Reductions and pauses do not free funds. Renew each UTC month.</p>
  </fieldset>
}

export function Allocations() {
  const { data, error, dataUpdatedAt } = useQuery({
    queryKey: ['allocations'], queryFn: () => read(api.GET('/api/ai-allocations')), refetchInterval: 15000,
  })
  return <section className="mx-auto max-w-6xl px-8 py-4 text-sm">
    <h2 className="mb-2 text-base font-semibold">BYOK allocations · UTC</h2>
    <Observation at={dataUpdatedAt} failed={!!error} />
    {error && <p role="alert">Cannot read the fleet ledger.</p>}
    {data?.filter((row) => row.month === month() && Number(row.limitEur) > 0).map((row) => {
      const percent = 100 * Number(row.reservedEur) / Number(row.limitEur)
      return <div key={row.month} className="my-2 flex items-center gap-3">
        <progress className="h-2 w-52 accent-slate-800" max={100} value={percent} aria-label="Fleet allocation used" />
        <span className={percent >= 90 ? 'font-medium text-amber-800' : ''}>
          {percent.toFixed(1)}% reserved · {percent >= 100 ? 'No remaining allocation' : '€' + (Number(row.limitEur) - Number(row.reservedEur)).toFixed(2) + ' available'}
        </span>
      </div>
    })}
    {data?.map((row) => <p key={row.month}>
      {row.month} · €{row.reservedEur} reserved {row.month === month() && <>of €{row.limitEur} </>}across {row.installations} installations
    </p>)}
    <p className="text-muted-foreground">These are reserved estimates. Each portal keeps its own provider usage.</p>
  </section>
}
