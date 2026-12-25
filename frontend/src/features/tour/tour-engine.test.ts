import assert from 'node:assert/strict'
import { test } from 'node:test'
import { currentStep, placeCard, presentSteps, spotlight, takenTours } from './tour-engine.ts'
import type { TourStep } from './tour-types.ts'

const step = (id: string): TourStep => ({ id, title: id, shows: '', read: '', act: '' })
const all = ['a', 'b', 'c', 'd'].map(step)
const viewport = { width: 1200, height: 800 }
const card = { width: 384, height: 240 }

test('only sections on the page are part of the tour, in the order of the texts', () => {
  assert.deepEqual(presentSteps(all, new Set(['d', 'b'])).map((s) => s.id), ['b', 'd'])
})

test('a step whose section is on the page stays the current step', () => {
  assert.equal(currentStep(all, new Set(['a', 'b']), 'b'), 'b')
})

test('when the section of the current step goes away, the next one on the page takes over', () => {
  assert.equal(currentStep(all, new Set(['a', 'c', 'd']), 'b'), 'c')
})

test('when nothing after the lost section is left, the tour steps back', () => {
  assert.equal(currentStep(all, new Set(['a', 'b']), 'd'), 'b')
})

test('without any section left, and before the first step, the introduction shows', () => {
  assert.equal(currentStep(all, new Set(), 'b'), null)
  assert.equal(currentStep(all, new Set(['a']), null), null)
})

test('the light leaves a small margin around the section', () => {
  assert.deepEqual(spotlight({ top: 200, left: 100, width: 300, height: 100 }, viewport, 64), {
    top: 194, left: 94, width: 312, height: 112,
  })
})

test('a section taller than the screen is lit from the header to the bottom edge', () => {
  assert.deepEqual(spotlight({ top: -500, left: 0, width: 1200, height: 3000 }, viewport, 64), {
    top: 64, left: 0, width: 1200, height: 736,
  })
})

test('a section scrolled off the screen has no light', () => {
  assert.equal(spotlight({ top: -500, left: 0, width: 300, height: 100 }, viewport, 64), null)
  assert.equal(spotlight({ top: 900, left: 0, width: 300, height: 100 }, viewport, 64), null)
})

test('the card goes below the section, above it when there is no room below, then beside it', () => {
  assert.deepEqual(placeCard({ top: 100, left: 50, width: 600, height: 200 }, card, viewport), { top: 312, left: 50 })
  assert.deepEqual(placeCard({ top: 500, left: 50, width: 600, height: 250 }, card, viewport), { top: 248, left: 50 })
  assert.deepEqual(placeCard({ top: 70, left: 20, width: 600, height: 700 }, card, viewport), { top: 70, left: 632 })
  assert.deepEqual(placeCard({ top: 70, left: 580, width: 600, height: 700 }, card, viewport), { top: 70, left: 184 })
})

test('a section that fills the screen gets the card in its bottom right corner', () => {
  assert.deepEqual(placeCard({ top: 64, left: 0, width: 1200, height: 736 }, card, viewport), { top: 548, left: 804 })
})

test('the card never leaves the screen', () => {
  assert.deepEqual(placeCard({ top: 100, left: 1000, width: 190, height: 100 }, card, viewport), { top: 212, left: 804 })
  const phone = { width: 375, height: 600 }
  assert.deepEqual(placeCard({ top: 64, left: 0, width: 375, height: 536 }, { width: 351, height: 300 }, phone), { top: 288, left: 12 })
  assert.deepEqual(placeCard({ top: 64, left: 0, width: 375, height: 536 }, { width: 351, height: 700 }, phone), { top: 12, left: 12 })
})

test('the card goes to the top when the bottom corner would hide most of the section', () => {
  const phone = { width: 375, height: 667 }
  const phoneCard = { width: 351, height: 315 }
  assert.deepEqual(placeCard({ top: 278, left: 10, width: 355, height: 349 }, phoneCard, phone), { top: 12, left: 12 })
  // A section that reaches further up keeps its first lines in view.
  assert.deepEqual(placeCard({ top: 138, left: 10, width: 355, height: 529 }, phoneCard, phone), { top: 340, left: 12 })
})

test('without a section the card is in the middle', () => {
  assert.deepEqual(placeCard(null, card, viewport), { top: 280, left: 408 })
})

test('stored tours are read back, and damaged storage counts as none taken', () => {
  assert.deepEqual(takenTours('["dashboard","sla"]'), ['dashboard', 'sla'])
  for (const damaged of [null, '', '{', '{"a":1}', 'null', '7']) assert.deepEqual(takenTours(damaged), [])
  assert.deepEqual(takenTours('["dashboard",3,null]'), ['dashboard'])
})
