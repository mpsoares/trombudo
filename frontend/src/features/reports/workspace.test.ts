import assert from 'node:assert/strict'
import { test } from 'node:test'
import { historyRefreshInterval, loadReportProjects, retentionValue } from './workspace.ts'

test('report scopes preserve project order across pages and handle empty portfolios', async () => {
  const projects = Array.from({ length: 205 }, (_, i) => ({ id: String(i) }))
  const pages: number[] = []
  const loaded = await loadReportProjects(async (page) => {
    pages.push(page)
    return { items: projects.slice((page - 1) * 200, page * 200), totalCount: '205' }
  })
  assert.deepEqual(pages, [1, 2])
  assert.deepEqual(loaded, projects)
  assert.deepEqual(await loadReportProjects(async () => ({ items: [], totalCount: 0 })), [])
})

test('incomplete or overlapping pages never become successful project lists', async () => {
  const first = { items: [{ id: 'one' }], totalCount: 2 }
  await assert.rejects(loadReportProjects(async () => first), /retry/)
  await assert.rejects(loadReportProjects(async (page) => page === 1 ? first : { items: [], totalCount: 2 }), /retry/)
  await assert.rejects(loadReportProjects(async (page) => {
    if (page === 2) throw new Error('Second page failed')
    return first
  }), /Second page failed/)
})

test('retention accepts whole days only and never substitutes the default while typing', () => {
  for (const invalid of ['', ' ', '0', '-1', '1.5', '366', 'NaN']) assert.equal(retentionValue(invalid), null)
  for (const days of [1, 14, 365]) assert.equal(retentionValue(String(days)), days)
})

test('history refreshes at the first expiry or the next active job poll', () => {
  const now = Date.parse('2026-01-01T00:00:00Z')
  const item = (status: string, ms: number) => ({ status, expiresAtUtc: new Date(now + ms).toISOString() })
  assert.equal(historyRefreshInterval([], now), false)
  assert.equal(historyRefreshInterval([item('Completed', 9000), item('Failed', 5000)], now), 5000)
  assert.equal(historyRefreshInterval([item('Pending', 9000)], now), 3000)
  assert.equal(historyRefreshInterval([item('Running', 9000), item('Completed', 400)], now), 400)
  assert.equal(historyRefreshInterval([item('Expired', 100), item('Completed', -1)], now), false)
  assert.equal(historyRefreshInterval([item('Completed', 30 * 86400000)], now), 2_147_483_647)
})
