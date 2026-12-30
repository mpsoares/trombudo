import type { Tour } from '@/features/tour/tour-types'

export const watchlistTour: Tour = {
  about: 'Vulnerabilities in products that are not software packages, matched by keyword and optional local vendor, product, and version-scope refinements against NVD, ENISA EUVD and KEV.',
  steps: [
    {
      id: 'watchlist.filters',
      title: 'Filter advisories',
      shows: 'Filters by status, severity, exploited flag, watchlist rule, version match and text search.',
      read: 'Rules with a version scope drop provably out-of-scope advisories while keeping unconfirmed ones. Matches here never change findings or SLA scores.',
      act: 'Narrow the list to new, exploited, or in-scope advisories, or filter down to a single product keyword.',
    },
    {
      id: 'watchlist.list',
      title: 'Matched advisories',
      shows: 'Each matched vulnerability with its severity, exploited and version-match badges, affected versions, matched keyword, sources, status, reference links and work item.',
      read: 'AppSec Auditors, Auditors and Admins can acknowledge, dismiss with a note, or update notes. Any signed-in user can create a work item when the selected provider has a destination for advisories.',
      act: 'Review affected versions and links to NVD, GitHub or EUVD, then update status or create a work item.',
    },
  ],
}
