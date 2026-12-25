import type { Tour } from '@/features/tour/tour-types'

export const findingsTour: Tour = {
  about: 'The triage inbox: the findings of all active projects in one list, with the most urgent on top.',
  steps: [
    {
      id: 'findings.presets',
      title: 'Presets',
      shows: 'Ready-made filters for common questions, such as known exploited (KEV) or overdue findings.',
      read: 'The dark one is active. None is dark when your own filters differ from all presets.',
      act: 'Start with KEV, then Overdue SLA. A preset replaces the filters below.',
    },
    {
      id: 'findings.filters',
      title: 'Filters',
      shows: 'All ways to narrow the list, from project and team to severity, type and ticket.',
      read: 'EPSS is the estimated chance of an attack in the next 30 days, from 0 to 1. The filters are part of the address, so a link shows others the same list.',
      act: 'Combine as many as you need. Select Apply after you type in a field.',
    },
    {
      id: 'findings.actions',
      title: 'Export and tickets',
      shows: 'Actions for the whole list, or for the findings that you ticked.',
      read: 'Export CSV holds every finding that matches the filters, not only this page. The ticket button appears once you tick a finding.',
      act: 'Export the list, or make one Azure DevOps ticket per project for the ticked findings. You see what will be created before you confirm.',
    },
    {
      id: 'findings.table',
      title: 'Findings',
      shows: 'One row per finding in a project, with its severity, package, fix and deadline.',
      read: 'KEV comes first, then severity, EPSS and age. Unconfirmed means that the last scan was not complete, so nobody knows yet whether it is fixed.',
      act: 'Open Details for the advisory and a link to share. Create a ticket, or ask for a suppression when a finding is not a real risk.',
    },
  ],
}
