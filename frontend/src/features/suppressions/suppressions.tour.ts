import type { Tour } from '@/features/tour/tour-types'

export const suppressionsTour: Tour = {
  about: 'Suppressions are exceptions with an end date, for a vulnerability, package or license that you accept for now.',
  steps: [
    {
      id: 'suppressions.queue',
      title: 'Pending Approvals Queue',
      shows: 'Requests that wait for a decision, from people and from repository rules.',
      read: 'A request changes nothing until it is approved: the finding stays open, its deadline keeps running, and builds still fail on it.',
      act: 'Read the reason, then approve or reject. You see only requests that you can decide on, and only an Admin can approve their own. Tick several requests to give them the same decision.',
    },
    {
      id: 'suppressions.filters',
      title: 'Find or add a suppression',
      shows: 'A search and filters for all suppressions, also those that ended.',
      read: 'Unmatched rules have no current finding on the default branch. That does not prove that they can go: another branch may need them.',
      act: 'Filter by status, scope or rule state. Admins can add a suppression. The auditor roles can request one here.',
    },
    {
      id: 'suppressions.table',
      title: 'Suppressions',
      shows: 'What is suppressed, for which project, why, and until when.',
      read: 'An approved suppression pauses the deadline. It reaches pipelines at their next scan. When it ends, the finding opens again.',
      act: 'AppSec Auditors can edit, extend or remove one for a vulnerability, License Auditors one for a license, and Auditors and Admins all of them. To ask for a suppression, open the finding and choose Request suppression.',
    },
  ],
}
