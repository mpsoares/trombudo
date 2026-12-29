import type { components } from '../../api/schema'

type Artifact = components['schemas']['ReportArtifactResponse']

export function retentionValue(value: string): number | null {
  const days = Number(value)
  return Number.isInteger(days) && days >= 1 && days <= 365 ? days : null
}

type HistoryItem = Pick<Artifact, 'status' | 'expiresAtUtc'>

export function historyRefreshInterval(items: HistoryItem[], now = Date.now()): number | false {
  let delay = Infinity
  for (const item of items) {
    if (item.status === 'Expired') continue
    if (item.status === 'Pending' || item.status === 'Running') delay = Math.min(delay, 3000)
    const remaining = Date.parse(item.expiresAtUtc) - now
    // Browser timers are limited to a signed 32-bit delay. Let the server decide expiry.
    if (remaining > 0) delay = Math.min(delay, remaining, 2_147_483_647)
  }
  return Number.isFinite(delay) ? delay : false
}
