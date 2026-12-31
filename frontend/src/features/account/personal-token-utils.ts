export const MAX_ACTIVE_PERSONAL_TOKENS = 10
export const DEFAULT_PERSONAL_TOKEN_EXPIRY_DAYS = 90
export const MIN_PERSONAL_TOKEN_EXPIRY_DAYS = 1
export const MAX_PERSONAL_TOKEN_EXPIRY_DAYS = 365

export type PersonalTokenStatus = 'Active' | 'Expired' | 'Revoked'

export interface PersonalTokenSummary {
  id: string
  status: PersonalTokenStatus
}

export function canRevokePersonalToken(token: Pick<PersonalTokenSummary, 'status'>): boolean {
  return token.status !== 'Revoked'
}

export function countActivePersonalTokens(tokens: ReadonlyArray<Pick<PersonalTokenSummary, 'status'>>): number {
  return tokens.filter((t) => t.status === 'Active').length
}

export function isAtPersonalTokenLimit(tokens: ReadonlyArray<Pick<PersonalTokenSummary, 'status'>>): boolean {
  return countActivePersonalTokens(tokens) >= MAX_ACTIVE_PERSONAL_TOKENS
}

export function validateCreatePersonalTokenInput(
  rawName: string,
  rawDays: string,
): { ok: true; name: string; expiresInDays: number } | { ok: false; error: string } {
  const name = rawName.trim()
  if (name.length < 1 || name.length > 100) {
    return { ok: false, error: 'Token name is required and must be 1 to 100 characters.' }
  }
  if (/[\u0000-\u001f\u007f]/.test(name)) {
    return { ok: false, error: 'Token name cannot contain control characters.' }
  }

  const trimmedDays = rawDays.trim()
  if (trimmedDays === '') {
    return { ok: true, name, expiresInDays: DEFAULT_PERSONAL_TOKEN_EXPIRY_DAYS }
  }

  if (!/^\d+$/.test(trimmedDays)) {
    return {
      ok: false,
      error: `Expiry must be a whole number between ${MIN_PERSONAL_TOKEN_EXPIRY_DAYS} and ${MAX_PERSONAL_TOKEN_EXPIRY_DAYS} days.`,
    }
  }

  const expiresInDays = Number.parseInt(trimmedDays, 10)
  if (expiresInDays < MIN_PERSONAL_TOKEN_EXPIRY_DAYS || expiresInDays > MAX_PERSONAL_TOKEN_EXPIRY_DAYS) {
    return {
      ok: false,
      error: `Expiry must be between ${MIN_PERSONAL_TOKEN_EXPIRY_DAYS} and ${MAX_PERSONAL_TOKEN_EXPIRY_DAYS} days.`,
    }
  }

  return { ok: true, name, expiresInDays }
}

export function personalTokenBadgeVariant(status: PersonalTokenStatus): 'outline' | 'secondary' | 'destructive' {
  switch (status) {
    case 'Active':
      return 'outline'
    case 'Expired':
      return 'secondary'
    case 'Revoked':
      return 'destructive'
  }
}
