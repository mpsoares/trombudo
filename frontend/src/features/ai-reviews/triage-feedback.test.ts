import assert from 'node:assert/strict'
import { test } from 'node:test'
import { suggestedInstruction, suggestionKey, validationFor } from './triage-feedback.ts'

test('workflow changes retain a confirmation without assuming an unknown finding was validated', () => {
  for (const status of ['Open', 'Fixed', 'RiskAccepted']) {
    assert.equal(validationFor(status, 'Confirmed'), 'Confirmed')
    assert.equal(validationFor(status, 'Unknown'), 'Unknown')
    assert.equal(validationFor(status, 'FalsePositive'), 'Unknown')
  }
  assert.equal(validationFor('FalsePositive', 'Confirmed'), 'FalsePositive')
  assert.equal(validationFor('Confirmed', 'FalsePositive'), 'Confirmed')
})

test('only recognized templates and CWE numbers can enter guidance drafts', () => {
  const pattern = { projectId: 'p', projectName: 'Demo', category: 'CodeSecurity', identifier: 'CWE-79', findings: 3, pullRequests: 2 }
  assert.match(suggestedInstruction(suggestionKey(pattern))!, /CWE-79/)
  assert.equal(suggestionKey({ ...pattern, identifier: 'other text' }), 'code')
  assert.equal(suggestionKey({ ...pattern, category: 'DependencyRisk' }), 'dependency')
  for (const input of ['CWE-79\nextra', 'CWE-1234567', 'not a template', null]) {
    assert.equal(suggestedInstruction(input), null)
  }
})
