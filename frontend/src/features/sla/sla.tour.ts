import type { Tour } from '@/features/tour/tour-types'

export const slaTour: Tour = {
  about: 'Shows whether vulnerabilities are fixed before their deadline (SLA), and how that changed over time. All dates use UTC.',
  steps: [
    {
      id: 'sla.filters',
      title: 'Period and filters',
      shows: 'The period, the project and the kinds of findings that the page covers.',
      read: 'New only leaves out findings that were already there before the period. KEV means known to be exploited.',
      act: 'Choose a period of up to a year or your own dates, a project, and one or more severities. Reset filters goes back to the last 30 days.',
    },
    {
      id: 'sla.outcomes',
      title: 'Outcomes',
      shows: 'Findings past their deadline, findings close to it, and fixes made in time or too late.',
      read: 'The first two are open at the end of the period. The other two are fixes that a scan confirmed during the period.',
      act: 'Select a number to list its findings below. Select it again to clear the choice.',
    },
    {
      id: 'sla.open',
      title: 'Unresolved at period end',
      shows: 'All findings still open at the end of the period, and those that need no attention for the deadline.',
      read: 'On track has time left. Paused has an approved suppression. No SLA means that no deadline applies.',
      act: 'Select a state to list its findings below.',
    },
    {
      id: 'sla.daily',
      title: 'Daily SLA outcomes',
      shows: 'The four outcomes for each day, and the mean time to resolve.',
      read: 'Open findings are counted again each day they stay open. A fix is counted once, on its day. Every fix counts here, also one that was later undone, so numbers can be higher than on the dashboard.',
      act: 'Select a part of a bar to list the findings of that day.',
    },
    {
      id: 'sla.details',
      title: 'Findings behind the numbers',
      shows: 'The findings for the number or the bar that you selected.',
      read: 'Without a selection it lists warnings, breaches and fixes of the whole period. Due is the deadline.',
      act: 'Select something above to change the list, or Clear selection to see everything again.',
    },
  ],
}

export const slaSettingsTour: Tour = {
  about: 'The rules that say how long a team has to fix a finding.',
  steps: [
    {
      id: 'sla-settings.scope',
      title: 'Where the rules apply',
      shows: 'The level whose rules you see: the whole organization, one tier or one project.',
      read: 'The most specific rule wins: a project rule beats a tier rule, and a tier rule beats the organization.',
      act: 'Choose a level to see its rules.',
    },
    {
      id: 'sla-settings.rules',
      title: 'Deadlines per severity',
      shows: 'The time to fix a finding, and when the warning starts, for KEV and for each severity.',
      read: 'Times are hours: 24 is one day. A warning at 80% comes when a fifth of the time is left. KEV beats severity. Inherit takes the rule from the level above.',
      act: 'AppSec Auditors, Auditors and Admins can edit and save. A change also applies to open findings, counted from the day they were first seen, so some can be overdue at once.',
    },
  ],
}
