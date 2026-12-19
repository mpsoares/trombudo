import { toNumber } from '@/lib/format'

/** Only these background jobs accept manual runs via `POST /api/v1/admin/jobs/{jobName}/run`. */
export const MANUAL_JOBS = new Set(['FeedSync', 'ActiveScan', 'ReportsDigest', 'ReportGenerator', 'ReportCleanup'])

/** Format a .NET TimeSpan string like `06:00:00` or `7.00:00:00` into a short cadence label. */
export function formatJobInterval(raw: string): string {
  const match = /^(?:(\d+)\.)?(\d{2}):(\d{2}):(\d{2})/.exec(raw.trim())
  if (!match) return raw
  const days = Number(match[1] ?? 0)
  const hours = Number(match[2] ?? 0)
  const minutes = Number(match[3] ?? 0)
  const seconds = Number(match[4] ?? 0)
  const parts: string[] = []
  if (days > 0) parts.push(`${days}d`)
  if (hours > 0) parts.push(`${hours}h`)
  if (minutes > 0) parts.push(`${minutes}m`)
  if (seconds > 0 && parts.length === 0) parts.push(`${seconds}s`)
  return parts.length > 0 ? `Every ${parts.join(' ')}` : raw
}

export function formatDurationMs(value: number | string | null | undefined): string {
  if (value === null || value === undefined) return '—'
  const ms = toNumber(value)
  if (ms < 1000) return `${Math.round(ms)} ms`
  const sec = ms / 1000
  if (sec < 60) return `${sec.toFixed(sec < 10 ? 1 : 0)} s`
  const mins = Math.floor(sec / 60)
  const rem = Math.round(sec % 60)
  return rem > 0 ? `${mins}m ${rem}s` : `${mins}m`
}

export function jobStatusBadgeClass(status: string | null | undefined): string {
  switch (status) {
    case 'Succeeded':
      return 'border-emerald-200 bg-emerald-50 text-emerald-700'
    case 'Running':
      return 'border-sky-200 bg-sky-50 text-sky-700'
    case 'Failed':
      return 'border-red-200 bg-red-50 text-red-700'
    case 'Skipped':
      return 'border-amber-200 bg-amber-50 text-amber-700'
    default:
      return 'border-border bg-muted text-muted-foreground'
  }
}
