import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { allTours, tourFor, tourKey } from './tours.ts'

const src = join(import.meta.dirname, '../..')
const anchors = readdirSync(src, { recursive: true, encoding: 'utf8' })
  .filter((file) => file.endsWith('.tsx'))
  .flatMap((file) => [...readFileSync(join(src, file), 'utf8').matchAll(/data-tour="([\w.-]+)"/g)].map((match) => match[1]!))
const steps = allTours.flatMap((tour) => tour.steps)

test('every step explains a section that exists', () => {
  assert.deepEqual([...new Set(steps.map((step) => step.id))].filter((id) => !anchors.includes(id)), [])
})

test('every marked section is explained', () => {
  const explained = new Set(steps.map((step) => step.id))
  assert.deepEqual([...new Set(anchors)].filter((id) => !explained.has(id)), [])
})

test('a tour explains each section once', () => {
  for (const tour of allTours) {
    const ids = tour.steps.map((step) => step.id)
    assert.deepEqual(ids, [...new Set(ids)])
  }
})

test('every card answers all three questions', () => {
  for (const tour of allTours) assert.ok(tour.about)
  for (const step of steps) for (const text of [step.title, step.shows, step.read, step.act]) assert.ok(text.trim(), step.id)
})

test('pages before sign-in have no tour', () => {
  assert.equal(tourFor({ page: 'login' }), null)
  assert.equal(tourFor({ page: 'not-found' }), null)
  assert.ok(tourFor({ page: 'admin', section: 'feeds' }))
})

test('tabs and admin sections are remembered on their own, projects are not', () => {
  assert.equal(tourKey({ page: 'admin', section: 'ai-review' }, ''), 'admin.ai-review')
  assert.equal(tourKey({ page: 'project-detail', projectId: 'a', reviewId: 'b' }, ''), 'project-detail.ai-review-detail')
  assert.equal(tourKey({ page: 'admin', section: 'feeds' }, ''), 'admin.feeds')
  assert.equal(tourKey({ page: 'project-detail', projectId: 'a' }, '?tab=scans&compare=1'), 'project-detail.scans')
  assert.equal(tourKey({ page: 'project-detail', projectId: 'b' }, ''), 'project-detail.overview')
  assert.equal(tourKey({ page: 'findings' }, '?isKev=true'), 'findings')
  assert.equal(tourKey({ page: 'compliance' }, '?project=a'), 'compliance.signals')
  assert.equal(tourKey({ page: 'compliance' }, '?tab=products'), 'compliance.products')
  assert.equal(tourKey({ page: 'compliance' }, '?tab=cases&case=a'), 'compliance.case')
})
