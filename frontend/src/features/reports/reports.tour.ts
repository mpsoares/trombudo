import type { Tour } from '@/features/tour/tour-types'

import { digestStep } from '../integrations/digest.tour.ts'

export const reportsTour: Tour = {
  about: 'Turns the portal\'s data into files for managers, auditors and other tools. This tour explains the tab that is open. Open another tab and start it again to see that one.',
  steps: [
    {
      id: 'reports.tabs',
      title: 'Report types',
      shows: 'Four kinds of reports, and the history of saved ones.',
      read: 'A direct export downloads at once and is not kept. A saved snapshot is made in the background and stays in History for everyone who may see it.',
      act: 'Choose the report you need. A report always holds every row that matches its filters.',
    },
    {
      id: 'reports.executive',
      title: 'Executive summary',
      shows: 'The state of the organization or of one product group: grade, trend, deadlines and the best upgrades.',
      read: 'It counts findings the way the dashboard does. Preview opens a page that you can print.',
      act: 'Choose the period and scope, then preview or download. Every auditor role and Admins can also save a snapshot, for example as PDF.',
    },
    digestStep,
    {
      id: 'reports.technical',
      title: 'Technical report',
      shows: 'Every finding with its severity, fix, reachability and suppression, for one project or for many.',
      read: 'SARIF is a format that code scanning tools read. The boxes decide whether dev, test and excluded packages are in the report.',
      act: 'Set the filters. Download one project at once, or generate a snapshot for PDF. Only the auditor roles and Admins can report on all projects together.',
    },
    {
      id: 'reports.license',
      title: 'License and compliance report',
      shows: 'Licenses in use, policy violations and accepted risks, and the NOTICE file that names the authors of the packages.',
      read: 'The risk-acceptance register lists the suppressions with their reasons and end dates.',
      act: 'Choose a project or group and generate a file. The snapshots need the License Auditor, Auditor or Admin role.',
    },
    {
      id: 'reports.decision-register',
      title: 'Decision register',
      shows: 'Every package decision, license policy, and license identification rule — both in force and ended — with who decided, when, why, and how it ended.',
      read: 'Suppressions stay in the risk-acceptance register above. Missing historical values read Not recorded and every matching row is included.',
      act: 'Filter by type, state, project, or UTC date window, then export printable HTML, CSV, or JSON.',
    },
    {
      id: 'reports.sbom',
      title: 'SBOM export',
      shows: 'The full package list of one project, as a software bill of materials (SBOM).',
      read: 'CycloneDX and SPDX are the standard formats that customers and tools ask for. Most tools read SPDX 2.3; choose 3.0.1 when someone asks for it. CSV opens in a spreadsheet. The VEX files say for each known vulnerability whether it affects the project.',
      act: 'Choose a project and download, or save a snapshot to keep the list as it is today.',
    },
    {
      id: 'reports.history',
      title: 'Saved snapshots',
      shows: 'The saved reports, with their format, state, size and end date.',
      read: 'A report shows the data of the moment it was made. Pending and Running are still being made. Expired files are gone. Developers see only reports on a single project.',
      act: 'Filter the list, refresh it, and download what is ready.',
    },
    {
      id: 'reports.retention',
      title: 'Retention',
      shows: 'How many days saved reports are kept.',
      read: 'After that a background job removes the files. The default is 30 days.',
      act: 'Admins can set 1 to 365 days. Download what you must keep for longer.',
    },
  ],
}
