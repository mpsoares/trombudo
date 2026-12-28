import type { Tour } from '@/features/tour/tour-types'

export const sprawlTour: Tour = {
  about: 'Shows packages that your projects use in several versions at once. Fewer versions means fewer things to patch.',
  steps: [
    {
      id: 'sprawl.filters',
      title: 'Filters',
      shows: 'The packages, teams and tiers that the page covers.',
      read: 'A package is listed from two versions on. Type Unassigned as the team for projects without an owner team.',
      act: 'Set your filters and select Apply. A higher number of versions shows the worst cases.',
    },
    {
      id: 'sprawl.totals',
      title: 'Totals',
      shows: 'How many packages are used in more than one version, and how many versions are too many.',
      read: 'Extra versions counts everything beyond one version per package. It should go down over time.',
      act: 'Compare teams or tiers by changing the filters.',
    },
    {
      id: 'sprawl.table',
      title: 'Packages with several versions',
      shows: 'For each package its number of versions and projects, the newest version in use, and a running campaign.',
      read: 'Newest in use is the newest version in your projects. The package may have a newer release.',
      act: 'Select Versions to see which project uses which version. From there AppSec Auditors, Auditors and Admins can start an upgrade campaign.',
    },
  ],
}

export const campaignsTour: Tour = {
  about: 'An upgrade campaign asks all projects to move one package to a target version by a date, and shows how far they are.',
  steps: [
    {
      id: 'campaigns.actions',
      title: 'List and new campaign',
      shows: 'Which campaigns are listed: all, active or closed.',
      read: 'Nobody has to report progress. The portal works it out from the latest scan of every active project.',
      act: 'Filter by status. AppSec Auditors, Auditors and Admins can start a new campaign.',
    },
    {
      id: 'campaigns.card',
      title: 'A campaign',
      shows: 'The package and its target version, the due date, and the progress in total and per team.',
      read: 'A project is done when its latest scan shows the target version or a newer one. Overdue means that the date has passed and projects are still behind.',
      act: 'Show projects lists who is behind. AppSec Auditors, Auditors and Admins can edit, close or reopen a campaign. A closed one stays as history.',
    },
  ],
}
