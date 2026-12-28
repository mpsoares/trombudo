import type { Tour } from '@/features/tour/tour-types'

export const auditTour: Tour = {
  about: 'The record of who changed what in the portal, and when. Only auditors and Admins can see it.',
  steps: [
    {
      id: 'audit.filters',
      title: 'Filters',
      shows: 'Ways to find an entry: by person, action, kind of object and date.',
      read: 'The number at the top right is the number of matching entries.',
      act: 'Narrow the list, for example to one person or to suppressions. Reset clears all filters.',
    },
    {
      id: 'audit.table',
      title: 'Entries',
      shows: 'One row per change, newest first, with the person or key that made it.',
      read: 'Entries cannot be changed or deleted here. License Auditors do not see entries about exploited vulnerabilities and compliance cases.',
      act: 'Select View JSON to see the details of a change.',
    },
  ],
}
