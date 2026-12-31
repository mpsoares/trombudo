import assert from 'node:assert/strict'
import test from 'node:test'
import { formatUserAiFixBudget, validateAiFixBudgetInput } from './ai-fix-budget-utils.ts'

test('validateAiFixBudgetInput accepts zero monthly budget and blank daily limit', () => {
  assert.deepEqual(validateAiFixBudgetInput('0', ''), {
    ok: true,
    monthlyTokenLimit: 0,
    dailyRequestLimit: null,
  })
  assert.deepEqual(validateAiFixBudgetInput('500000', '50'), {
    ok: true,
    monthlyTokenLimit: 500000,
    dailyRequestLimit: 50,
  })
})

test('validateAiFixBudgetInput rejects negative monthly or out-of-range daily limits', () => {
  assert.equal(validateAiFixBudgetInput('-1', '50').ok, false)
  assert.equal(validateAiFixBudgetInput('100.5', '50').ok, false)
  assert.equal(validateAiFixBudgetInput('100000', '0').ok, false)
  assert.equal(validateAiFixBudgetInput('100000', '501').ok, false)
  assert.equal(validateAiFixBudgetInput('100000', 'abc').ok, false)
})

test('formatUserAiFixBudget distinguishes disabled budgets from active quotas', () => {
  assert.deepEqual(formatUserAiFixBudget(0, 0, 50), { enabled: false, summary: 'Off', dailyLabel: '—' })
  assert.deepEqual(formatUserAiFixBudget(250000, 12000, null), {
    enabled: true,
    summary: '12,000 / 250,000',
    dailyLabel: 'Unlimited/day',
  })
  assert.deepEqual(formatUserAiFixBudget(250000, 12000, 25), {
    enabled: true,
    summary: '12,000 / 250,000',
    dailyLabel: '25/day',
  })
})
