import { useQuery } from '@tanstack/react-query'
import { ChartColumn } from 'lucide-react'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { apiClient } from '@/lib/api-client'
import { Link } from '@/lib/router'

const count = (value: number | string) => Number(value).toLocaleString()
const usd = (value: number | string | null) => value == null ? '—' :
  Number(value).toLocaleString('en-US', { style: 'currency', currency: 'USD', maximumFractionDigits: 6 })

export function AiUsagePanel() {
  const usage = useQuery({
    queryKey: ['ai-review', 'usage'],
    queryFn: async () => {
      const { data } = await apiClient.GET('/api/v1/admin/ai-review/usage', { params: { query: { days: 30 } } })
      if (!data) throw new Error('Could not load usage.')
      return data
    },
    refetchInterval: 60_000,
  })
  const data = usage.data
  const peak = Math.max(1, ...(data?.days.map(day => Number(day.tokens)) ?? []))
  return (
    <Card data-tour="admin.ai-usage">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base"><ChartColumn className="size-4 text-primary" /> Review usage</CardTitle>
        <CardDescription>Month to date in UTC. Spend includes only recorded prices. Connection tests count toward the global cap.</CardDescription>
      </CardHeader>
      <CardContent className="space-y-5 text-sm">
        {usage.isPending && <p role="status">Loading usage…</p>}
        {usage.isError && <p role="alert" className="text-destructive">Usage unavailable. Retrying shortly.</p>}
        {data && <>
          <dl className="grid gap-4 sm:grid-cols-4">
            <div className="sm:col-span-2">
              <dt className="text-muted-foreground">Tokens used</dt>
              <dd><strong className="text-xl">{count(data.tokens)}</strong> / {count(data.monthlyTokenLimit)}</dd>
              <progress aria-label="Monthly tokens used" className="h-2 w-full accent-primary" value={Number(data.tokens)} max={Number(data.monthlyTokenLimit)} />
            </div>
            <div><dt className="text-muted-foreground">Estimated spend</dt><dd className="text-xl font-semibold">{usd(data.estimatedCostUsd)}</dd></div>
            <div><dt className="text-muted-foreground">Cache hit rate</dt><dd className="text-xl font-semibold">{data.cacheHitRate == null ? '—' : (Number(data.cacheHitRate) * 100).toFixed(1) + '%'}</dd></div>
          </dl>
          <figure>
            <figcaption className="mb-2 text-xs text-muted-foreground">Daily tokens · Last 30 days through today (UTC)</figcaption>
            <ol className="flex h-14 items-end gap-1 border-b">
              {data.days.map(day => <li key={day.date} title={day.date + ' · ' + count(day.tokens) + ' tokens'}
                className="flex-1 rounded-t-sm bg-primary/75 hover:bg-primary" style={{ height: Number(day.tokens) ? Math.max(2, 100 * Number(day.tokens) / peak) + '%' : 0 }}>
                <span className="sr-only">{day.date}, {count(day.tokens)} tokens</span>
              </li>)}
            </ol>
          </figure>
          {data.projects.length === 0 ? <p className="text-muted-foreground">No usage recorded this month.</p> :
            <Table>
              <TableHeader><TableRow>{['Project', 'Reviews', 'Cache hits', 'Tokens', 'Monthly cap', 'Spend'].map(label => <TableHead key={label}>{label}</TableHead>)}</TableRow></TableHeader>
              <TableBody>{data.projects.map(row => (
                <TableRow key={row.projectId ?? 'other'}>
                  <TableCell>{row.projectId ? <Link className="text-primary hover:underline" to={'/projects/' + row.projectId + '?tab=ai-reviews'}>{row.name}</Link> : 'Tests & deleted projects'}</TableCell>
                  <TableCell>{count(row.reviews)}</TableCell><TableCell>{count(row.cacheHits)}</TableCell>
                  <TableCell>{count(row.tokens)}</TableCell><TableCell>{row.monthlyTokenLimit == null ? '—' : count(row.monthlyTokenLimit)}</TableCell>
                  <TableCell>{usd(row.estimatedCostUsd)}</TableCell>
                </TableRow>
              ))}</TableBody>
            </Table>}
        </>}
      </CardContent>
    </Card>
  )
}
