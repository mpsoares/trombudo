import { useQuery } from '@tanstack/react-query'
import { Wrench } from 'lucide-react'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { apiClient } from '@/lib/api-client'

const count = (value: number | string) => Number(value).toLocaleString()
const usd = (value: number | string | null | undefined) =>
  value == null ? '—' : Number(value).toLocaleString('en-US', { style: 'currency', currency: 'USD', maximumFractionDigits: 6 })

export function AiFixUsagePanel() {
  const usage = useQuery({
    queryKey: ['ai-fix', 'usage'],
    queryFn: async () => {
      const { data } = await apiClient.GET('/api/v1/admin/ai-fix/usage', { params: { query: { days: 30 } } })
      if (!data) throw new Error('Could not load AI Fix usage.')
      return data
    },
    refetchInterval: 60_000,
  })
  const data = usage.data
  const peak = Math.max(1, ...(data?.days.map((day) => Number(day.tokens)) ?? []))
  const cap = Number(data?.monthlyTokenLimit ?? 0)
  const used = Number(data?.tokens ?? 0)

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <Wrench className="size-4 text-primary" /> Developer AI Fix usage
        </CardTitle>
        <CardDescription>
          Month to date in UTC for local CLI AI Fix proposals. Accounted completely separately from CI PR reviews.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-5 text-sm">
        {usage.isPending && <p role="status">Loading AI Fix usage…</p>}
        {usage.isError && <p role="alert" className="text-destructive">AI Fix usage unavailable. Retrying shortly.</p>}
        {data && (
          <>
            <dl className="grid gap-4 sm:grid-cols-3">
              <div className="sm:col-span-2">
                <dt className="text-muted-foreground">AI Fix pool tokens used</dt>
                <dd>
                  <strong className="text-xl">{count(used)}</strong> / {cap === 0 ? '0 (paused)' : count(cap)}
                </dd>
                <progress
                  aria-label="Monthly AI Fix pool tokens used"
                  className="h-2 w-full accent-primary"
                  value={used}
                  max={Math.max(1, cap)}
                />
              </div>
              <div>
                <dt className="text-muted-foreground">Estimated spend</dt>
                <dd className="text-xl font-semibold">{usd(data.estimatedCostUsd)}</dd>
              </div>
            </dl>
            <figure>
              <figcaption className="mb-2 text-xs text-muted-foreground">Daily AI Fix tokens · Last 30 days through today (UTC)</figcaption>
              <ol className="flex h-14 items-end gap-1 border-b">
                {data.days.map((day) => (
                  <li
                    key={day.date}
                    title={day.date + ' · ' + count(day.tokens) + ' tokens'}
                    className="flex-1 rounded-t-sm bg-primary/75 hover:bg-primary"
                    style={{ height: Number(day.tokens) ? Math.max(2, (100 * Number(day.tokens)) / peak) + '%' : 0 }}
                  >
                    <span className="sr-only">
                      {day.date}, {count(day.tokens)} tokens
                    </span>
                  </li>
                ))}
              </ol>
            </figure>
            {data.developers.length === 0 ? (
              <p className="text-muted-foreground">No developers have AI Fix budgets or usage this month.</p>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    {['Developer', 'Assigned budget', 'Daily cap', 'Requests', 'Tokens used', 'Spend'].map((label) => (
                      <TableHead key={label}>{label}</TableHead>
                    ))}
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {data.developers.map((row) => (
                    <TableRow key={row.userId}>
                      <TableCell>
                        <div className="font-medium">{row.displayName}</div>
                        <div className="text-xs text-muted-foreground">{row.email}</div>
                      </TableCell>
                      <TableCell>{Number(row.monthlyTokenLimit) === 0 ? 'Disabled' : count(row.monthlyTokenLimit)}</TableCell>
                      <TableCell>{row.dailyRequestLimit == null ? 'Unlimited' : `${count(row.dailyRequestLimit)}/day`}</TableCell>
                      <TableCell>{count(row.requests)}</TableCell>
                      <TableCell>{count(row.tokens)}</TableCell>
                      <TableCell>{usd(row.estimatedCostUsd)}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </>
        )}
      </CardContent>
    </Card>
  )
}
