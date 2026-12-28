import type { components } from '@/api/schema'

type Schemas = components['schemas']
export type CraCase = Schemas['CraCaseResponse']
export type CraCaseItem = Schemas['CraCaseItem']
export type CraStep = Schemas['CraStep']
export type CraStepResponse = Schemas['CraStepResponse']
export type CraStepState = Schemas['CraStepState']
export type Release = Schemas['ReleaseResponse']
export type ReleaseFinding = Schemas['ReleaseFindingResponse']
export type CreatedRelease = Schemas['CreateReleaseResponse']
export type ProjectDetail = Schemas['ProjectDetailResponse']
export type Product = Schemas['ProductResponse']
export type Decision = NonNullable<Schemas['CraDecision']>
export type NotReportableReason = NonNullable<Schemas['CraNotReportableReason']>

export const STEP_LABELS: Record<CraStep, string> = {
  EarlyWarning: 'Early warning',
  Notification: '72-hour notification',
  FinalReport: 'Final report',
  UsersInformed: 'Users informed',
  MaintainerInformed: 'Maintainer of the component informed',
  FixShared: 'Fix shared with the maintainer',
  VulnerabilityPublished: 'Fixed vulnerability published',
}

export const REPORTS: readonly CraStep[] = ['EarlyWarning', 'Notification', 'FinalReport']

export const DECISION_LABELS: Record<Decision, string> = {
  Reportable: 'Has to be reported',
  Voluntary: 'Reported voluntarily',
  NotReportable: 'Does not have to be reported',
}

export const REASON_LABELS: Record<NotReportableReason, string> = {
  NotExploitedInProduct: 'Not exploited in our product',
  CodeNotReachable: 'Our product does not reach the vulnerable code',
  KnownBefore: 'We knew of the exploitation before 11 September 2026',
  ProductOutOfScope: 'The product is out of scope',
  Other: 'Another reason',
}

export const KIND_LABELS: Record<Schemas['CraCaseKind'], string> = {
  ExploitedVulnerability: 'Exploited vulnerability',
  SevereIncident: 'Severe incident',
}

export const SCOPE_LABELS: Record<Schemas['ProductScope'], string> = {
  Undecided: 'Not decided',
  InScope: 'In scope',
  OutOfScope: 'Out of scope',
}

const STATE_LABELS: Record<CraStepState, string> = {
  Open: 'Open',
  Overdue: 'Overdue',
  Done: 'Done',
  DoneLate: 'Done late',
  NotNeeded: 'Not needed',
  Optional: 'Optional',
  WaitingForMeasure: 'Waiting for a fix or mitigation',
  WaitingForNotification: 'Waiting for the 72-hour notification',
  CheckMeasureTime: 'Check the time of the fix. It is before the company became aware',
}

export function stepStateText(state: CraStepState, deadline: string | null): string {
  return state === 'Done' && deadline ? 'Done in time' : STATE_LABELS[state]
}

/** Two units at most. Always rounded down, so it never promises more time than there is. */
export function timeLeft(deadline: string, now: number): string {
  const minutes = Math.floor(Math.abs(Date.parse(deadline) - now) / 60_000)
  const suffix = Date.parse(deadline) >= now ? 'left' : 'late'
  const [days, hours, rest] = [Math.floor(minutes / 1440), Math.floor((minutes % 1440) / 60), minutes % 60]
  const parts = days > 0
    ? [`${days} ${days === 1 ? 'day' : 'days'}`, hours > 0 && `${hours} h`]
    : [hours > 0 && `${hours} h`, rest > 0 && `${rest} min`]
  return `${parts.filter(Boolean).join(' ') || 'less than 1 min'} ${suffix}`
}

/** With the time zone, because a legal deadline may be read by people in several. */
export function formatMoment(value: string): string {
  return new Intl.DateTimeFormat(undefined, {
    year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', timeZoneName: 'short',
  }).format(new Date(value))
}

function inputValue(iso: string): string {
  const date = new Date(iso)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`
}

/** For `<input type="datetime-local">`, in the time zone of the browser. */
export const toInput = (iso: string | null | undefined): string => (iso ? inputValue(iso) : '')

/** The time as the API takes it, in UTC. An input has no seconds, so an unchanged time is sent as it was stored. */
export function fromInput(value: string, stored: string | null | undefined): string | null {
  if (!value) return null
  if (stored && inputValue(stored) === value) return stored
  return new Date(value).toISOString()
}

/** A refusal in full: these forms need both what is wrong and what to do about it. */
export function problemMessage(error: unknown): string {
  const problem = (error ?? {}) as { title?: string | null; detail?: string | null; errors?: Record<string, string[]> }
  if (problem.errors) return Object.values(problem.errors).flat().join(' ')
  if (!problem.title) return 'The portal did not answer. Try again.'
  return problem.detail ? `${problem.title.replace(/\.$/, '')}. ${problem.detail}` : `${problem.title.replace(/\.$/, '')}.`
}

/** The packages have gaps, and nobody accepted that yet. */
export const isPartialRefusal = (error: unknown): boolean => (error as { code?: string } | null | undefined)?.code === 'release_partial'

/** What the last check of a release found, in one line. Only packages that the product runs with count as its vulnerabilities. */
export function checkText({ checkedAt, vulnerabilities, devOnlyVulnerabilities, withdrawnAt }: Pick<Release, 'checkedAt' | 'vulnerabilities' | 'devOnlyVulnerabilities' | 'withdrawnAt'>): string {
  if (withdrawnAt) return 'No longer checked'
  if (!checkedAt) return 'Not checked yet'
  const count = Number(vulnerabilities)
  const devOnly = Number(devOnlyVulnerabilities)
  const known = count === 0 ? 'No known vulnerability' : `${count} known ${count === 1 ? 'vulnerability' : 'vulnerabilities'}`
  return devOnly === 0 ? known : `${known} in production packages, ${devOnly} in dev or test packages`
}

/** Vulnerabilities of dev and test packages are left out unless asked for. One that is known to be exploited always shows. */
export const isHiddenByDefault = (finding: Pick<ReleaseFinding, 'isDevOnly' | 'isKev'>): boolean => finding.isDevOnly && !finding.isKev

/** For dates such as 2026-12-31. The last day of February stays in February, as the portal counts it. */
export function addYears(date: string, years: number): string {
  const [year, month, day] = date.split('-').map(Number)
  if (!year || !month || !day) return ''
  const isLeap = new Date(Date.UTC(year + years, 1, 29)).getUTCMonth() === 1
  return `${String(year + years).padStart(4, '0')}${month === 2 && day === 29 && !isLeap ? '-02-28' : date.slice(-6)}`
}

/** Splits a name from the API into words, such as DecisionNote. */
const words = (name: string): string => name.replace(/(?<=[a-z])[A-Z]/g, (letter) => ` ${letter.toLowerCase()}`)

/** One change in the history of a case. */
export function changeText({ field, from, to }: Schemas['CraChange']): string {
  const [name = '', detail] = field.split('.')
  const label = detail ? `${STEP_LABELS[name as CraStep] ?? words(name)}, ${words(detail).toLowerCase()}` : words(name)
  const show = (value: string | null) => {
    if (value === null) return 'nothing'
    if (field === 'Decision') return DECISION_LABELS[value as Decision] ?? value
    if (field === 'DecisionReason') return REASON_LABELS[value as NotReportableReason] ?? value
    // Only these hold times. A typed text that looks like one stays as it is.
    return field.endsWith('At') ? formatMoment(value) : value
  }
  return `${label}: ${show(from)} → ${show(to)}`
}

export const countryName = (code: string): string => new Intl.DisplayNames(['en'], { type: 'region' }).of(code) ?? code
