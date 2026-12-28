import type { Tour } from '@/features/tour/tour-types'

export const watchlistTour: Tour = {
  about: 'Vulnerabilities in products that are not software packages, matched by keyword against NVD, ENISA EUVD and KEV.',
  steps: [
    {
      id: 'watchlist.filters',
      title: 'Filter advisories',
      shows: 'Filters by status, severity, exploited flag, watchlist rule and text search.',
      read: 'Advisories are matched by product name, so check whether the version you run is affected. Matches here never change findings or SLA scores.',
      act: 'Narrow the list to new or exploited advisories, or filter down to a single product keyword.',
    },
    {
      id: 'watchlist.list',
      title: 'Matched advisories',
      shows: 'Each matched vulnerability with its severity, exploited badge, matched keyword, sources, status, reference links and work item.',
      read: 'AppSec Auditors, Auditors and Admins can acknowledge, dismiss with a note, or update notes. Any signed-in user can create an Azure DevOps work item when the global integration is enabled.',
      act: 'Open the links to NVD, GitHub or EUVD to check affected versions, then review status or create a work item.',
    },
  ],
}
