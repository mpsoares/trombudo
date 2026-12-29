/** Who may decide what. The server enforces it (`AuditorAreas.cs`); the UI only shows what will work. */
export const USER_ROLES = ['Dev', 'LicenseAuditor', 'AppSecAuditor', 'Auditor', 'Admin'] as const
export type UserRole = (typeof USER_ROLES)[number]

export const ROLE_LABELS: Record<UserRole, string> = {
  Dev: 'Dev',
  LicenseAuditor: 'License Auditor',
  AppSecAuditor: 'AppSec Auditor',
  Auditor: 'Auditor',
  Admin: 'Admin',
}

export const ROLE_HELP: Record<UserRole, string> = {
  Dev: 'Sees projects, findings and reports, requests suppressions and triages AI findings with retained content across all projects.',
  LicenseAuditor: 'Decides on license policies, package approvals and license suppressions. AI review access is limited to metadata.',
  AppSecAuditor: 'Triages AI findings, accepts risk and decides on vulnerability suppressions, compliance cases, SLA policies, watchlist matches and upgrade campaigns.',
  Auditor: 'Does the work of a License Auditor and an AppSec Auditor, and decides on suppressions of whole packages.',
  Admin: 'Can do everything, including users, settings and integrations.',
}

type TargetType = 'Cve' | 'Package' | 'License'

export interface Areas {
  canDecideLicenses: boolean
  canDecideAppSec: boolean
  canTriageAiReviews: boolean
  isAnyAuditor: boolean
  isAdmin: boolean
}

export function areasOf(roles: readonly string[]): Areas {
  const has = (role: UserRole) => roles.some((r) => r.toLowerCase() === role.toLowerCase())
  const isAdmin = has('Admin')
  const both = isAdmin || has('Auditor')
  const canDecideLicenses = both || has('LicenseAuditor')
  const canDecideAppSec = both || has('AppSecAuditor')
  const canTriageAiReviews = canDecideAppSec || has('Dev')
  return { canDecideLicenses, canDecideAppSec, canTriageAiReviews, isAnyAuditor: canDecideLicenses || canDecideAppSec, isAdmin }
}

/** A package suppression hides vulnerability and license findings, so it needs both areas. */
export function canDecide(areas: Areas, type: TargetType): boolean {
  if (type === 'Cve') return areas.canDecideAppSec
  if (type === 'License') return areas.canDecideLicenses
  return areas.canDecideAppSec && areas.canDecideLicenses
}

/** Who decides on a type, in the words the server uses when it refuses. */
export function reviewersOf(type: TargetType): string {
  if (type === 'Cve') return 'an AppSec Auditor, Auditor or Admin'
  if (type === 'License') return 'a License Auditor, Auditor or Admin'
  return 'an Auditor or Admin'
}

/** The one type that a specialist decides on. Undefined for someone who decides on all of them. */
export function queueTargetType(areas: Areas): 'Cve' | 'License' | undefined {
  if (areas.canDecideAppSec === areas.canDecideLicenses) return undefined
  return areas.canDecideAppSec ? 'Cve' : 'License'
}

/** The name in a rule file is not verified, so a request that came from one belongs to nobody. */
export function isOwnRequest(rule: { requestedBy: string; requestedFromBranch?: string | null }, user: string | null): boolean {
  return rule.requestedFromBranch == null && user !== null && rule.requestedBy.toLowerCase() === user.toLowerCase()
}

export function parseRole(value: string | null | undefined): UserRole | null {
  return USER_ROLES.find((role) => role === value) ?? null
}

/** A role that is no user role, such as that of an API key, keeps its own name. */
export function roleLabel(role: string): string {
  const known = parseRole(role)
  return known ? ROLE_LABELS[known] : role
}
