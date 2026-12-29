import assert from 'node:assert/strict'
import { test } from 'node:test'
import { availablePage, hasUnappliedSearch } from './review-state.ts'

test('bulk decisions wait for both visible search fields to match the applied filters', () => {
  const applied = { search: 'demo', license: 'MIT' }
  assert.equal(hasUnappliedSearch({ search: ' demo ', license: 'MIT ' }, applied), false)
  assert.equal(hasUnappliedSearch({ ...applied, search: 'demo2' }, applied), true)
  assert.equal(hasUnappliedSearch({ ...applied, license: '' }, applied), true)
  assert.equal(hasUnappliedSearch({ ...applied, license: 'ISC' }, applied), true)
})

test('license lists preserve a requested page while loading and recover after removals', () => {
  assert.equal(availablePage(2, 25, undefined), 2)
  assert.equal(availablePage(2, 25, 26), 2)
  assert.equal(availablePage(2, 25, '25'), 1)
  assert.equal(availablePage(5, 50, 51), 2)
  assert.equal(availablePage(2, 25, 0), 1)
  assert.equal(availablePage(1, 25, 90), 1)
})
