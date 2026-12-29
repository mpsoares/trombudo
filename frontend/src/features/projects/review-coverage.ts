import type { components } from '../../api/schema'

type Review = components['schemas']['AiReview']

export function hasReviewResult(review: Review) {
  return review.status === 'Completed' || review.status === 'CachedHit'
}

export function coverageLabel(review: Review): string {
  switch (review.coverageStatus) {
    case 'Pending': return 'Pending'
    case 'NotReviewed': return 'Not reviewed'
    case 'Partial': return 'Partial coverage'
    case 'Scoped': return 'All eligible files'
    case 'Complete': return 'All changed files'
    default: return 'Coverage unknown'
  }
}

export function reviewedFiles(review: Review): string {
  if (review.filesReviewed == null) return hasReviewResult(review) ? 'Reviewed count unknown' : 'Awaiting result'
  if (review.filesEligible == null) return review.filesReviewed + ' reviewed'
  return review.filesReviewed + ' of ' + review.filesEligible + ' eligible files reviewed'
}

export function resultText(review: Review): string {
  if (review.status === 'Skipped') return 'Review skipped. No assessment was made.'
  if (review.status === 'Failed') return 'Review failed. No completed assessment is available.'
  if (!hasReviewResult(review)) return 'Waiting for results…'
  if (Number(review.findingsCount) > 0) return review.findingsCount + ' findings · ' + review.highOrCriticalCount + ' high or critical'
  if (review.coverageStatus === 'Partial') return 'No findings reported. Some files, package context or code context were omitted.'
  if (review.coverageStatus === 'Scoped') return 'No findings reported in the eligible files. Excluded files were not reviewed.'
  if (review.coverageStatus !== 'Complete') return 'No findings reported. Full coverage cannot be verified.'
  return 'No findings reported in the reviewed changes.'
}
