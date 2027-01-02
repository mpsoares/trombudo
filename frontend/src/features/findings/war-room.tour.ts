import type { Tour } from '@/features/tour/tour-types'

export const warRoomTour: Tour = {
  about: 'For the moment a new vulnerability makes the news: find out in a minute which projects are affected, and alert their teams.',
  steps: [
    {
      id: 'war-room.search',
      title: 'Check exposure',
      shows: 'A search over the packages of all active projects.',
      read: 'A CVE or GHSA number also uses public advisory data. A package with a version range looks only at the stored packages. The results appear below: totals, then the affected projects by tier and team.',
      act: 'Type an advisory number, a package such as lodash@<4.17.21 or a Package URL, or select an example, and then Check impact. This changes nothing.',
    },
    {
      id: 'war-room.advisory',
      title: 'Advisory',
      shows: 'What you searched for, other names of the same vulnerability, and warnings about the data.',
      read: 'A yellow warning means that the answer may not be complete.',
      act: 'Select a number to read the advisory at its source, or download the impact as CSV, JSON or OpenVEX.',
    },
    {
      id: 'war-room.totals',
      title: 'Size of the problem',
      shows: 'How many projects use an affected package, how many of them are Tier 1, and how they use it.',
      read: 'A direct use can be upgraded in the project itself. A transitive one comes in through another package.',
      act: 'Start with the Tier 1 projects.',
    },
    {
      id: 'war-room.response',
      title: 'Response',
      shows: 'How many work items can be created for this search.',
      read: 'Projects without a ticket integration, or where everything is suppressed, are not counted.',
      act: 'Admins can select Review response to see the list, and confirm there. Until then nothing is sent.',
    },
    {
      id: 'war-room.releases',
      title: 'Affected releases',
      shows: 'Released versions of your products that contain an affected package. Only with Include CRA releases.',
      read: 'Development only means that the package builds or tests the product and is not part of it.',
      act: 'Open a case under Compliance if a release is affected. Nothing is created from here.',
    },
    {
      id: 'war-room.projects',
      title: 'Affected projects',
      shows: 'The affected projects of one tier and owner team, with their packages and tickets. Each tier and team has its own group.',
      read: 'Inventory match means that the package is there, but no scan reported a finding for it. Check whether the project is really exposed.',
      act: 'Open a project, a finding\'s advisory or its ticket.',
    },
  ],
}
