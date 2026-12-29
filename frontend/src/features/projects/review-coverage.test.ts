import assert from 'node:assert/strict'
import { test } from 'node:test'
import { coverageLabel, hasReviewResult, resultText, reviewedFiles } from './review-coverage.ts'

test('partial and scoped zero-finding reviews explain their limits', () => {
  const review = { status: 'CachedHit', coverageStatus: 'Partial', filesEligible: '4', filesReviewed: 3, findingsCount: 0 }
  assert.equal(coverageLabel(review), 'Partial coverage')
  assert.equal(reviewedFiles(review), '3 of 4 eligible files reviewed')
  assert.match(resultText(review), /omitted/)
  assert.match(resultText({ ...review, coverageStatus: 'Scoped' }), /Excluded files/)
  assert.equal(coverageLabel({ coverageStatus: 'Complete' }), 'All changed files')
  const omittedContext = { ...review, filesEligible: 1, filesReviewed: 1, codeContextEntriesIncluded: 1, codeContextEntriesOmitted: 2 }
  assert.match(resultText(omittedContext), /code context/)
})

test('old counts stay unknown and unfinished reviews have no findings result', () => {
  const old = { status: 'Completed', filesSubmitted: 3, coverageStatus: 'Unknown', findingsCount: 0 }
  assert.equal(reviewedFiles(old), 'Reviewed count unknown')
  assert.equal(reviewedFiles({ ...old, filesReviewed: 2 }), '2 reviewed')
  assert.match(resultText(old), /cannot be verified/)
  for (const status of ['Queued', 'Running', 'Skipped', 'Failed']) {
    assert.equal(hasReviewResult({ status }), false)
    assert.doesNotMatch(resultText({ status, findingsCount: 0 }), /findings/)
  }
})
