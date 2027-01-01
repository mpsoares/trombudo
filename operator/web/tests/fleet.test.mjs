import assert from 'node:assert/strict'
import test from 'node:test'
import { groups, matches, stale, summarize } from '../src/fleet.ts'

test('health partitions reconcile, alerts and updates overlap independently', () => {
  const company = { state: 'Running', problems: [], versionStatus: 'Current' }
  const fleet = [
    company,
    { ...company, versionStatus: 'Behind', lastOperation: { action: 'Backup', result: 'Failed' } },
    { ...company, problems: ['pod restarted'] },
    ...['NotReady', 'Incomplete', 'Removing', 'Suspended', 'Unreachable', 'NoAccess'].map(state => ({ ...company, state })),
  ]
  const counts = summarize(fleet)
  assert.deepEqual(counts, { All: 9, Running: 2, Attention: 4, Suspended: 1, Unavailable: 2, Updates: 1, 'Failed operations': 1 })
  assert.equal(groups.reduce((sum, group) => sum + counts[group], 0), fleet.length)
  for (const [label, count] of Object.entries(counts)) {
    assert.equal(fleet.filter(c => matches(c, label)).length, count)
  }
  assert.equal(summarize([]).All, 0)
})

test('failed refresh is stale immediately and a successful observation expires after three polls', () => {
  assert.equal(stale(100, false, 45099), false)
  assert.equal(stale(100, false, 45100), true)
  assert.equal(stale(100, true, 101), true)
  assert.equal(stale(46000, false, 46000), false)
})
