import assert from 'node:assert/strict'
import test from 'node:test'
import {
  canRevokePersonalToken,
  countActivePersonalTokens,
  DEFAULT_PERSONAL_TOKEN_EXPIRY_DAYS,
  isAtPersonalTokenLimit,
  MAX_ACTIVE_PERSONAL_TOKENS,
  personalTokenBadgeVariant,
  validateCreatePersonalTokenInput,
} from './personal-token-utils.ts'

test('validateCreatePersonalTokenInput trims valid names and defaults expiry to 90 days', () => {
  const result = validateCreatePersonalTokenInput('  Work laptop  ', '')
  assert.deepEqual(result, { ok: true, name: 'Work laptop', expiresInDays: DEFAULT_PERSONAL_TOKEN_EXPIRY_DAYS })
})

test('validateCreatePersonalTokenInput accepts 1 and 365 days and rejects out-of-range or invalid inputs', () => {
  assert.deepEqual(validateCreatePersonalTokenInput('Short', '1'), { ok: true, name: 'Short', expiresInDays: 1 })
  assert.deepEqual(validateCreatePersonalTokenInput('Annual', '365'), { ok: true, name: 'Annual', expiresInDays: 365 })
  assert.equal(validateCreatePersonalTokenInput('   ', '30').ok, false)
  assert.equal(validateCreatePersonalTokenInput('a'.repeat(101), '30').ok, false)
  assert.equal(validateCreatePersonalTokenInput('bad\nline', '30').ok, false)
  assert.equal(validateCreatePersonalTokenInput('Zero', '0').ok, false)
  assert.equal(validateCreatePersonalTokenInput('TooLong', '366').ok, false)
  assert.equal(validateCreatePersonalTokenInput('Decimal', '30.5').ok, false)
})

test('active token count and ten-token cap exclude expired and revoked tokens', () => {
  const tokens = [
    ...Array.from({ length: MAX_ACTIVE_PERSONAL_TOKENS - 1 }, (_, i) => ({ id: `a-${i}`, status: 'Active' as const })),
    { id: 'e-1', status: 'Expired' as const },
    { id: 'r-1', status: 'Revoked' as const },
  ]
  assert.equal(countActivePersonalTokens(tokens), 9)
  assert.equal(isAtPersonalTokenLimit(tokens), false)

  const atLimit = [...tokens, { id: 'a-last', status: 'Active' as const }]
  assert.equal(countActivePersonalTokens(atLimit), 10)
  assert.equal(isAtPersonalTokenLimit(atLimit), true)
})

test('revocation eligibility and badge variants match token status', () => {
  assert.equal(canRevokePersonalToken({ status: 'Active' }), true)
  assert.equal(canRevokePersonalToken({ status: 'Expired' }), true)
  assert.equal(canRevokePersonalToken({ status: 'Revoked' }), false)

  assert.equal(personalTokenBadgeVariant('Active'), 'outline')
  assert.equal(personalTokenBadgeVariant('Expired'), 'secondary')
  assert.equal(personalTokenBadgeVariant('Revoked'), 'destructive')
})
