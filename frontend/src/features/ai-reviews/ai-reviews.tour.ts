import type { Tour } from '@/features/tour/tour-types'

export const aiReviewsTour: Tour = {
  about: 'Review AI findings across projects, track precision and create Azure DevOps work items.',
  steps: [
    {
      id: 'ai-reviews.precision',
      title: 'Precision metrics',
      shows: 'Confirmed findings, false positives, precision rate and reviews run across the selected 30-day or 90-day window, grouped by project and first-review model.',
      read: 'Each finding counts once under its first model. Fixed or reopened confirmations still count. Unknown outcomes are excluded.',
      act: 'Compare 30 and 90 days. If false positives recur across PRs, review a suggested check and propose project guidance for approval.',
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
      act: 'Check validation separately when fixing or reopening a finding. Save your decision before creating a work item. Only AppSec Auditors, Auditors and Admins can accept risk or revise an accepted decision.',
    },
    {
      id: 'ai-reviews.benchmarks',
      title: 'Model benchmarks',
      shows: 'Versioned labeled evaluation sets and side-by-side model comparison runs with precision, recall, F1, latency, failures and token cost.',
      read: 'Benchmark runs use equivalent approved inputs and stay completely separate from live PR review traffic and usage ledgers.',
      act: 'Propose or approve a labeled evaluation set, then have an Admin run a model comparison and inspect per-case scores.',
    },
  ],
}
