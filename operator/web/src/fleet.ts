import type { Company } from './api/client'

export const groups = ['Running', 'Attention', 'Suspended', 'Unavailable'] as const
export type FleetFilter = typeof groups[number] | 'All' | 'Updates' | 'Failed operations'

export function stale(updatedAt: number, failed: boolean, now: number) {
  return failed || !updatedAt || now - updatedAt >= 45_000
}

export function health(company: Company): typeof groups[number] {
  switch (company.state) {
    case 'Unreachable':
    case 'NoAccess':
      return 'Unavailable'
    case 'Suspended':
      return 'Suspended'
    case 'Running':
      return company.problems.length ? 'Attention' : 'Running'
    default:
      return 'Attention'
  }
}

export function matches(company: Company, filter: FleetFilter) {
  switch (filter) {
    case 'All': return true
    case 'Updates': return company.versionStatus === 'Behind'
    case 'Failed operations': return ['Failed', 'Interrupted'].includes(company.lastOperation?.result ?? '')
    default: return health(company) === filter
  }
}

export function summarize(companies: Company[]) {
  const counts: Record<FleetFilter, number> = {
    All: companies.length, Running: 0, Attention: 0, Suspended: 0, Unavailable: 0, Updates: 0, 'Failed operations': 0,
  }
  for (const company of companies) {
    counts[health(company)]++
    if (matches(company, 'Updates')) counts.Updates++
    if (matches(company, 'Failed operations')) counts['Failed operations']++
  }
  return counts
}
