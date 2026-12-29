import type { Tour } from '@/features/tour/tour-types'

export const aiReviewsTour: Tour = {
  about: 'Review AI findings across projects, track precision and create Azure DevOps work items.',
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
      act: 'Add a note, save your decision and create a work item once confirmed. Only AppSec Auditors, Auditors and Admins can accept risk or revise an accepted decision.',
    },
  ],
}
