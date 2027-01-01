import { useQuery } from '@tanstack/react-query'
import { apiClient, extractErrorMessage } from '@/lib/api-client'

import { regional } from '@/lib/format'

export function AiCostHistory() {
  const eur = new Intl.NumberFormat(regional.language, { style: 'currency', currency: 'EUR', maximumFractionDigits: 6 })
  const { data, error } = useQuery({
    queryKey: ['admin', 'ai-costs'],
    queryFn: async () => {
      const result = await apiClient.GET('/api/v1/admin/ai-costs')
      if (!result.data) throw new Error(extractErrorMessage(result.error, 'Cannot load AI costs.'))
      return result.data
    },
    refetchInterval: 60000,
  })
  if (error) return <p role="alert">{error.message}</p>
  if (!data?.length) return null
  return <section className="space-y-2 overflow-auto rounded-lg border p-4 text-sm">
    <h3 className="font-semibold">BYOK · Estimated costs in EUR</h3>
    <p>Monthly totals use provider-reported tokens. Unconfirmed calls stay reserved. Forecasts use the current daily average.</p>
    <table className="w-full text-left">
      <thead><tr>{['UTC month', 'Workload', 'Tokens', 'Estimate', 'Reserved', 'Pending', 'Forecast', 'Peak alert'].map((h) => <th key={h} className="p-2">{h}</th>)}</tr></thead>
      <tbody>{data.map((row) => <tr key={row.month + row.workload} className="border-t">
        <td className="p-2">{row.month}</td><td>{row.workload}</td><td>{Number(row.tokens).toLocaleString()}</td>
        <td>{eur.format(Number(row.estimatedEur))}</td><td>{eur.format(Number(row.reservedEur))}</td><td>{row.unconfirmed}</td>
        <td>{eur.format(Number(row.forecastEur))}</td><td>{Number(row.alertPercent) > 0 ? row.alertPercent + '%' : '—'}</td>
      </tr>)}</tbody>
    </table>
  </section>
}
