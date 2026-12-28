import type { Tour } from '@/features/tour/tour-types'

export const aiReviewsTour: Tour = {
  about: 'Cross-project AppSec triage queue for advisory AI pull request review findings, precision tracking and Azure DevOps work items.',
  steps: [
    {
      id: 'ai-reviews.precision',
      title: 'Precision metrics',
      shows: 'Confirmed findings, false positives, precision rate and reviews run across the selected 30-day or 90-day window, grouped by project and first-review model.',
      read: 'A finding counts once even if multiple pushes reported it, and is attributed to the model that first reported it.',
      act: 'Switch between 30 and 90 days to evaluate model and guidance quality over time.',
    },
    {
      id: 'ai-reviews.filters',
      title: 'Queue filters',
      shows: 'Filters by project, triage status, severity, category and confidence.',
      read: 'Open findings appear first by default, sorted from Critical down to Info.',
      act: 'Narrow the queue to focus on high-confidence issues or inspect false positives.',
    },
    {
      id: 'ai-reviews.queue',
      title: 'Findings queue',
      shows: 'Each deduplicated pull request finding with its repository, PR link, sighting count, stored content (when retained), triage controls and work item status.',
      read: 'Triaging a finding as False positive or Risk accepted keeps that decision across future pushes and excludes it from PR comments.',
      act: 'Review the finding, save a triage decision with an optional note, and create an Azure DevOps work item once confirmed.',
    },
  ],
}
