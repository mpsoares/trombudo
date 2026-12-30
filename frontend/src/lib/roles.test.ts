import assert from 'node:assert/strict'
import { test } from 'node:test'
import { areasOf, canDecide, isOwnRequest, parseRole, queueTargetType, reviewersOf, USER_ROLES } from './roles.ts'

test('a role decides only in its area', () => {
  const decides = (...roles: string[]) => (['Cve', 'License', 'Package'] as const).filter((t) => canDecide(areasOf(roles), t))
  assert.deepEqual(decides('Dev'), [])
  assert.deepEqual(decides('LicenseAuditor'), ['License'])
  assert.deepEqual(decides('AppSecAuditor'), ['Cve'])
  assert.deepEqual(decides('Auditor'), ['Cve', 'License', 'Package'])
  assert.deepEqual(decides('Admin'), ['Cve', 'License', 'Package'])
  assert.deepEqual(decides('licenseauditor', 'AppSecAuditor'), ['Cve', 'License', 'Package'])
})

test('AI triage requires Dev or an AppSec role and grants no additional risk authority', () => {
  for (const roles of [['Dev'], ['dev', 'LicenseAuditor']]) {
    assert.equal(areasOf(roles).canTriageAiReviews, true)
    assert.equal(areasOf(roles).canDecideAppSec, false)
  }
  for (const role of ['AppSecAuditor', 'Auditor', 'Admin']) {
    assert.equal(areasOf([role]).canTriageAiReviews, true)
    assert.equal(areasOf([role]).canDecideAppSec, true)
  }
  for (const roles of [[], ['LicenseAuditor'], ['Pipeline'], ['unknown']]) {
    assert.equal(areasOf(roles).canTriageAiReviews, false)
  }
})

test('only an Admin sets up providers and responds to incidents', () => {
  assert.deepEqual(USER_ROLES.filter((role) => areasOf([role]).isAdmin), ['Admin'])
})

test('a specialist queue asks for one type', () => {
  assert.equal(queueTargetType(areasOf(['LicenseAuditor'])), 'License')
  assert.equal(queueTargetType(areasOf(['AppSecAuditor'])), 'Cve')
  assert.equal(queueTargetType(areasOf(['Auditor'])), undefined)
})

test('a request from a rule file is not an own request', () => {
  assert.equal(isOwnRequest({ requestedBy: 'A@x.test' }, 'a@x.test'), true)
  assert.equal(isOwnRequest({ requestedBy: 'a@x.test', requestedFromBranch: '' }, 'a@x.test'), false)
  assert.equal(isOwnRequest({ requestedBy: 'a@x.test' }, null), false)
})

test('every stored role is read back', () => {
  for (const role of USER_ROLES) assert.equal(parseRole(role), role)
  assert.equal(parseRole('Root'), null)
})

test('each type names who reviews it', () => {
  // The same words as the server uses when it refuses (`SuppressionEndpoints.Reviewers`).
  assert.equal(reviewersOf('Cve'), 'an AppSec Auditor, Auditor or Admin')
  assert.equal(reviewersOf('License'), 'a License Auditor, Auditor or Admin')
  assert.equal(reviewersOf('Package'), 'an Auditor or Admin')
})
