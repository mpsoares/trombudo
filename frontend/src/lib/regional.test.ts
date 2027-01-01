import test from 'node:test'
import assert from 'node:assert/strict'
import { applyRegional, fallback, formatDateTime, formatDateShort, money, resolveRegional } from './format.ts'

test('preferences inherit independently and invalid browser values fall back', () => {
  const tenant = { language: 'pt-PT', currency: 'EUR', timeZone: 'Europe/Lisbon' }
  assert.deepEqual(resolveRegional(null, {}), fallback)
  assert.deepEqual(resolveRegional(tenant, { language: 'bad', timeZone: 'bad', currency: 'GBP' }), { ...tenant, currency: 'GBP' })
  applyRegional(tenant)
  assert.match(formatDateTime('2026-03-29T01:30:00Z'), /02:30/)
  assert.match(money(25.5), /25,50/)
  applyRegional({ ...fallback, timeZone: 'America/New_York' })
  assert.match(formatDateShort('2026-01-01'), /01 Jan/)
  applyRegional(fallback)
})
