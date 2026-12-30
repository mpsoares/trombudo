import assert from 'node:assert/strict'
import { test } from 'node:test'
import { apiKeyStatusLabel, canRevokeApiKey, canRotateApiKey } from './api-key-utils.ts'

test('active keys can be rotated and revoked', () => {
  const activeKey = { isActive: true, revokedAt: null }
  assert.equal(canRotateApiKey(activeKey), true)
  assert.equal(canRevokeApiKey(activeKey), true)
  assert.equal(apiKeyStatusLabel(activeKey), 'Active')
})

test('expired non-revoked keys can be rotated but not revoked', () => {
  const expiredKey = { isActive: false, revokedAt: null }
  assert.equal(canRotateApiKey(expiredKey), true)
  assert.equal(canRevokeApiKey(expiredKey), false)
  assert.equal(apiKeyStatusLabel(expiredKey), 'Expired')
})

test('revoked keys can neither be rotated nor revoked', () => {
  const revokedKey = { isActive: false, revokedAt: '2026-12-30T10:00:00Z' }
  assert.equal(canRotateApiKey(revokedKey), false)
  assert.equal(canRevokeApiKey(revokedKey), false)
  assert.equal(apiKeyStatusLabel(revokedKey), 'Revoked')
})
