import type { components } from '@/api/schema'

export type RegionalDefaults = components['schemas']['RegionalDefaults']
export const fallback = { language: 'en-GB', timeZone: 'UTC', currency: 'EUR' }
export let regional = fallback

export function resolveRegional(tenant: RegionalDefaults | null | undefined, personal: Partial<RegionalDefaults>) {
  const base = tenant ?? fallback
  let timeZone = personal.timeZone || base.timeZone
  try {
    new Intl.DateTimeFormat('en', { timeZone })
  } catch {
    timeZone = base.timeZone
  }
  try {
    new Intl.DateTimeFormat('en', { timeZone })
  } catch {
    timeZone = 'UTC'
  }
  return {
    language: ['en-GB', 'pt-PT'].includes(personal.language ?? '') ? personal.language! : base.language,
    currency: ['EUR', 'GBP', 'USD'].includes(personal.currency ?? '') ? personal.currency! : base.currency,
    timeZone,
  }
}

export function applyRegional(value: RegionalDefaults) {
  regional = value
}

export function money(value: number, currency = regional.currency, language = regional.language) {
  return value.toLocaleString(language, { style: 'currency', currency, maximumFractionDigits: 6 })
}

type FindingSeverity = components['schemas']['FindingSeverity']
type FindingStatus = components['schemas']['FindingStatus']
type LicenseDecision = components['schemas']['LicenseDecision']
type ProjectCriticalityTier = components['schemas']['ProjectCriticalityTier']
type SuppressionStatus = components['schemas']['SuppressionStatus']

export function toNumber(value: number | string | null | undefined): number {
  if (value === null || value === undefined) return 0
  const parsed = typeof value === 'number' ? value : Number(value)
  return Number.isFinite(parsed) ? parsed : 0
}

/** A share as a whole percentage. Rounds down, so 376 of 377 is 99% and only a complete share is 100%. */
export function formatShare(part: number, total: number): string {
  if (total <= 0 || part <= 0) return '0%'
  const percent = Math.floor((part / total) * 100)
  return percent === 0 ? '<1%' : `${percent}%`
}

export function formatDateTime(value: string | null | undefined): string {
  if (!value) return regional.language === 'pt-PT' ? 'Nunca' : 'Never'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return new Intl.DateTimeFormat(regional.language, {
    timeZone: regional.timeZone,
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  }).format(date)
}

export function formatDateShort(value: string | null | undefined): string {
  if (!value) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return new Intl.DateTimeFormat(regional.language, {
    timeZone: /^\d{4}-\d{2}-\d{2}$/.test(value) ? 'UTC' : regional.timeZone,
    year: 'numeric',
    month: 'short',
    day: '2-digit',
  }).format(date)
}

export function formatEpss(value: number | string | null | undefined): string {
  if (value === null || value === undefined) return '—'
  const n = toNumber(value)
  return `${(n * 100).toFixed(2)}%`
}

export function severityBadgeClass(severity: FindingSeverity): string {
  switch (severity) {
    case 'Critical':
      return 'border-red-200 bg-red-100 text-red-800'
    case 'High':
      return 'border-orange-200 bg-orange-100 text-orange-800'
    case 'Medium':
      return 'border-amber-200 bg-amber-100 text-amber-800'
    case 'Low':
      return 'border-sky-200 bg-sky-100 text-sky-800'
    default:
      return 'border-border bg-secondary text-secondary-foreground'
  }
}

export function findingStatusBadgeClass(status: FindingStatus): string {
  switch (status) {
    case 'Open':
      return 'border-rose-200 bg-rose-50 text-rose-700'
    case 'Suppressed':
      return 'border-indigo-200 bg-indigo-50 text-indigo-700'
    case 'Resolved':
      return 'border-emerald-200 bg-emerald-50 text-emerald-700'
  }
}

export function licenseDecisionBadgeClass(decision: LicenseDecision): string {
  switch (decision) {
    case 'Approved':
      return 'border-emerald-200 bg-emerald-50 text-emerald-700'
    case 'ReviewRequired':
      return 'border-amber-200 bg-amber-50 text-amber-700'
    case 'Denied':
      return 'border-red-200 bg-red-50 text-red-700'
  }
}

export function suppressionStatusBadgeClass(status: SuppressionStatus, expired: boolean): string {
  if (expired || status === 'Expired') {
    return 'border-border bg-muted text-muted-foreground'
  }
  switch (status) {
    case 'Approved':
      return 'border-emerald-200 bg-emerald-50 text-emerald-700'
    case 'Pending':
      return 'border-amber-200 bg-amber-50 text-amber-700'
    case 'Rejected':
      return 'border-red-200 bg-red-50 text-red-700'
    default:
      return 'border-border bg-secondary text-secondary-foreground'
  }
}

export function tierBadgeClass(tier: ProjectCriticalityTier): string {
  switch (tier) {
    case 'Tier1':
      return 'border-red-200 bg-red-50 text-red-700'
    case 'Tier2':
      return 'border-blue-200 bg-blue-50 text-blue-700'
    case 'Tier3':
      return 'border-slate-200 bg-slate-50 text-slate-700'
    case 'Experimental':
      return 'border-purple-200 bg-purple-50 text-purple-700'
  }
}

export function tierLabel(tier: ProjectCriticalityTier): string {
  switch (tier) {
    case 'Tier1':
      return 'Tier 1 · Critical'
    case 'Tier2':
      return 'Tier 2 · Prod'
    case 'Tier3':
      return 'Tier 3 · Internal'
    case 'Experimental':
      return 'Experimental'
  }
}

export const NO_DATA_BADGE_CLASS = 'border-slate-300 bg-slate-100 text-slate-700'

/** A project or group without data has no score. Never show it as a grade. */
export function formatGrade(grade: string | null, score: number | string | null): string {
  return grade === null || score === null ? 'No data' : `${grade} · ${score}`
}

export function gradeBadgeClass(grade: string | null): string {
  if (grade === null) return NO_DATA_BADGE_CLASS
  switch (grade.toUpperCase()) {
    case 'A':
      return 'border-emerald-300 bg-emerald-100 text-emerald-800'
    case 'B':
      return 'border-teal-300 bg-teal-100 text-teal-800'
    case 'C':
      return 'border-amber-300 bg-amber-100 text-amber-800'
    case 'D':
      return 'border-orange-300 bg-orange-100 text-orange-800'
    default:
      return 'border-red-300 bg-red-100 text-red-800'
  }
}

export function formatDurationHours(hours: number | string | null | undefined): string {
  if (hours === null || hours === undefined) return '—'
  const h = toNumber(hours)
  if (h < 24) return `${h.toFixed(h < 10 ? 1 : 0)}h`
  const days = h / 24
  return `${days.toFixed(days < 10 ? 1 : 0)}d`
}

export function toLocalDateTimeInputValue(isoDate: string): string {
  const date = new Date(isoDate)
  if (Number.isNaN(date.getTime())) return ''
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`
}

export function defaultFutureExpiryInputValue(daysAhead = 30): string {
  const date = new Date(Date.now() + daysAhead * 24 * 60 * 60 * 1000)
  return toLocalDateTimeInputValue(date.toISOString())
}

/** A calendar date without a time, such as a campaign due date. Read as a local day so it never shifts by timezone. */
export function formatDateOnly(value: string | null | undefined): string {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(value ?? '')
  if (!match) return value || '—'
  const date = new Date(Number(match[1]), Number(match[2]) - 1, Number(match[3]))
  return new Intl.DateTimeFormat(regional.language, { year: 'numeric', month: 'short', day: '2-digit' }).format(date)
}

/** Local date for an `<input type="date">`, the given number of days from today. */
export function dateInputValue(daysAhead = 0): string {
  const date = new Date()
  date.setDate(date.getDate() + daysAhead)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`
}
