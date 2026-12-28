import assert from 'node:assert/strict'
import { test } from 'node:test'
import { addYears, changeText, checkText, fromInput, isHiddenByDefault, problemMessage, stepStateText, timeLeft } from './cra.ts'

const at = (text: string) => Date.parse(text)

test('the time left names what matters and never rounds a deadline away', () => {
  const deadline = '2026-12-02T10:00:00Z'
  assert.equal(timeLeft(deadline, at('2026-12-01T10:00:00Z')), '1 day left')
  assert.equal(timeLeft(deadline, at('2026-11-29T07:30:00Z')), '3 days 2 h left')
  assert.equal(timeLeft(deadline, at('2026-12-02T06:40:00Z')), '3 h 20 min left')
  assert.equal(timeLeft(deadline, at('2026-12-02T09:59:30Z')), 'less than 1 min left')
  assert.equal(timeLeft(deadline, at('2026-12-02T10:00:30Z')), 'less than 1 min late')
  assert.equal(timeLeft(deadline, at('2026-12-02T12:05:00Z')), '2 h 5 min late')
  assert.equal(timeLeft(deadline, at('2026-12-05T10:59:00Z')), '3 days late')
})

test('a time that nobody changed is sent as it was, with its seconds', () => {
  const stored = '2026-12-01T10:00:42+00:00'
  const local = new Date(stored)
  const pad = (n: number) => String(n).padStart(2, '0')
  const shown = `${local.getFullYear()}-${pad(local.getMonth() + 1)}-${pad(local.getDate())}T${pad(local.getHours())}:${pad(local.getMinutes())}`
  assert.equal(fromInput(shown, stored), stored)
  assert.equal(fromInput('', stored), null)
  const changed = fromInput('2026-12-03T08:15', stored)
  assert.match(changed!, /Z$/)
  assert.equal(at(changed!), new Date(2026, 11, 3, 8, 15).getTime())
})

test('a refusal says what is wrong and what to do', () => {
  assert.equal(problemMessage({ title: 'Someone else changed this case', detail: 'Reload the page.' }), 'Someone else changed this case. Reload the page.')
  assert.equal(problemMessage({ title: 'x', errors: { note: ['Explain why.'], reason: ['Choose one.'] } }), 'Explain why. Choose one.')
  assert.equal(problemMessage(undefined), 'The portal did not answer. Try again.')
})

test('five years are counted as the portal counts them', () => {
  assert.equal(addYears('2026-01-31', 5), '2031-01-31')
  assert.equal(addYears('2024-02-29', 5), '2029-02-28')
  assert.equal(addYears('2024-02-29', 4), '2028-02-29')
  assert.equal(addYears('', 5), '')
})

test('done is only called in time when there was a deadline', () => {
  assert.equal(stepStateText('Done', '2026-12-02T10:00:00Z'), 'Done in time')
  assert.equal(stepStateText('Done', null), 'Done')
  assert.equal(stepStateText('DoneLate', '2026-12-02T10:00:00Z'), 'Done late')
})

test('the history uses words, not names from the code', () => {
  assert.equal(changeText({ field: 'Decision', from: null, to: 'NotReportable' }), 'Decision: nothing → Does not have to be reported')
  assert.equal(changeText({ field: 'DecisionReason', from: 'KnownBefore', to: null }), 'Decision reason: We knew of the exploitation before 11 September 2026 → nothing')
  assert.equal(changeText({ field: 'EarlyWarning.Reference', from: 'A', to: 'B' }), 'Early warning, reference: A → B')
  assert.equal(changeText({ field: 'UserMeasures', from: null, to: 'KnownBefore' }), 'User measures: nothing → KnownBefore')
  assert.doesNotMatch(changeText({ field: 'AwareAt', from: null, to: '2026-12-01T10:00:00.0000000+00:00' }), /T10/)
})

test('a release that was not checked yet does not look clean', () => {
  const release = { checkedAt: null, vulnerabilities: 0, devOnlyVulnerabilities: 0, withdrawnAt: null }
  assert.equal(checkText(release), 'Not checked yet')
  assert.equal(checkText({ ...release, checkedAt: '2026-12-27T10:00:00Z' }), 'No known vulnerability')
  assert.equal(checkText({ ...release, checkedAt: '2026-12-27T10:00:00Z', vulnerabilities: '1' }), '1 known vulnerability')
  assert.equal(checkText({ checkedAt: '2026-12-27T10:00:00Z', vulnerabilities: 3, devOnlyVulnerabilities: 2, withdrawnAt: '2026-12-28T10:00:00Z' }), 'No longer checked')
})

test('vulnerabilities of dev and test packages are told apart, and exploited ones are never hidden', () => {
  const release = { checkedAt: '2026-12-27T10:00:00Z', vulnerabilities: 0, devOnlyVulnerabilities: 2, withdrawnAt: null }
  assert.equal(checkText(release), 'No known vulnerability in production packages, 2 in dev or test packages')
  assert.equal(checkText({ ...release, vulnerabilities: 3 }), '3 known vulnerabilities in production packages, 2 in dev or test packages')
  assert.equal(isHiddenByDefault({ isDevOnly: true, isKev: false }), true)
  assert.equal(isHiddenByDefault({ isDevOnly: true, isKev: true }), false)
  assert.equal(isHiddenByDefault({ isDevOnly: false, isKev: false }), false)
})
