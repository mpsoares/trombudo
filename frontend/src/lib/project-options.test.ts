import assert from 'node:assert/strict'
import { test } from 'node:test'
import { loadProjects, projectLabel } from './project-options.ts'

test('project selectors preserve project order across pages and handle empty portfolios', async () => {
  const projects = Array.from({ length: 205 }, (_, i) => ({ id: String(i) }))
  const pages: number[] = []
  const loaded = await loadProjects(async (page) => {
    pages.push(page)
    return { items: projects.slice((page - 1) * 200, page * 200), totalCount: '205' }
  })
  assert.deepEqual(pages, [1, 2])
  assert.deepEqual(loaded, projects)
  assert.deepEqual(await loadProjects(async () => ({ items: [], totalCount: 0 })), [])
})

test('incomplete or overlapping pages never become successful project lists', async () => {
  const first = { items: [{ id: 'one' }], totalCount: 2 }
  await assert.rejects(loadProjects(async () => first), /retry/)
  await assert.rejects(loadProjects(async (page) => page === 1 ? first : { items: [], totalCount: 2 }), /retry/)
  await assert.rejects(loadProjects(async (page) => {
    if (page === 2) throw new Error('Second page failed')
    return first
  }), /Second page failed/)
})

test('different slugs distinguish projects with the same display name', () => {
  assert.equal(projectLabel({ name: 'API', slug: 'payments' }), 'API (payments)')
  assert.equal(projectLabel({ name: 'API', slug: 'billing' }), 'API (billing)')
})
