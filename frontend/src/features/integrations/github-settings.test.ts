import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { components } from '@/api/schema'
import { asksForConsent, connectionState, missingPermissions, repositoryId } from './github-settings.ts'

const check: components['schemas']['GitHubConnectionTest'] = {
  app: 'tromba', account: 'acme', suspended: false, canReadMetadata: true, canWriteIssues: true, canWritePullRequests: true,
  writeAccessVerified: false, repositories: [], repositoriesComplete: true,
}

test('each state of the connection is told apart', () => {
  assert.equal(connectionState(false, { data: check, isError: false }), 'unconfigured')
  assert.equal(connectionState(true, { isError: false }), 'checking')
  // An earlier good answer does not hide that GitHub refuses now.
  assert.equal(connectionState(true, { data: check, isError: true }), 'inaccessible')
  assert.equal(connectionState(true, { data: { ...check, suspended: true }, isError: false }), 'suspended')
  assert.equal(connectionState(true, { data: { ...check, canWriteIssues: false }, isError: false }), 'limited')
  assert.equal(connectionState(true, { data: check, isError: false }), 'ready')
})

test('missing permissions are named', () => {
  assert.deepEqual(missingPermissions(check), [])
  assert.equal(missingPermissions({ ...check, canWriteIssues: false, canWritePullRequests: false }).length, 2)
})

test('a repository ID is a positive whole number', () => {
  assert.equal(repositoryId(' 101 '), 101)
  assert.equal(repositoryId(''), null)
  for (const text of ['acme/payments', '-1', '0', '1.5', '1e3', '99999999999999999999']) assert.equal(repositoryId(text), undefined, text)
})

test('consent is asked for public repositories only, and can always be withdrawn', () => {
  const repository = (visibility: string) => ({ id: 1, name: 'acme/a', visibility, hasIssues: true, blockedReason: null })
  assert.equal(asksForConsent('1', repository('public'), false), true)
  assert.equal(asksForConsent('1', repository('private'), true), false)
  assert.equal(asksForConsent('1', undefined, true), true)
  assert.equal(asksForConsent('1', undefined, false), false)
  assert.equal(asksForConsent('', undefined, true), false)
})
