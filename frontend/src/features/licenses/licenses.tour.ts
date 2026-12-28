import type { Tour } from '@/features/tour/tour-types'

export const licensesTour: Tour = {
  about: 'Which licenses and packages your projects may use. This tour explains the tab that is open. Open another tab and start it again to see that one.',
  steps: [
    {
      id: 'licenses.tabs',
      title: 'Four parts',
      shows: 'Policies decide on licenses. Package approvals decide on single packages. Identification rules name missing licenses. Inventory shows what is in use.',
      read: 'They work together: a rule finds the license, a policy decides on it, and a package approval beats the policy.',
      act: 'Switch between the parts here.',
    },
    {
      id: 'licenses.policy-filters',
      title: 'Find or add a policy',
      shows: 'A search and filters for the policies.',
      read: 'A policy for one project beats the global one for the same license.',
      act: 'Filter the list. License Auditors, Auditors and Admins can add a policy.',
    },
    {
      id: 'licenses.policy-table',
      title: 'License policies',
      shows: 'The decision for each license, for all projects (Global) or for one.',
      read: 'Approved is fine to use, Review required needs a look, and Denied is a violation that can fail a pipeline build.',
      act: 'License Auditors, Auditors and Admins can change a decision or remove it. You first see which dependencies it affects, and nothing is saved until you confirm.',
    },
    {
      id: 'licenses.approval-filters',
      title: 'Approval status and filters',
      shows: 'How many packages wait, and how many are approved or denied.',
      read: 'Every new package waits here for an audit, even when its license is allowed. Waiting for an audit does not fail a build by itself.',
      act: 'Choose a status and narrow by package, license or project. License Auditors, Auditors and Admins can also decide by pattern, for all packages whose name matches.',
    },
    {
      id: 'licenses.approval-table',
      title: 'Packages to audit',
      shows: 'Each package version with its license, what the license policy says, and the audit status.',
      read: 'The pipeline asks the portal about each package. A build fails on a package that is denied here, or whose license a policy denies. Approving a package overrides the policy, but says nothing about its vulnerabilities.',
      act: 'License Auditors, Auditors and Admins can tick packages, or take all that the filters show, and approve or deny them together.',
    },
    {
      id: 'licenses.decisions',
      title: 'Decisions',
      shows: 'Who approved or denied which packages, for which projects, and why.',
      read: 'A decision for one project comes before one for all projects.',
      act: 'License Auditors, Auditors and Admins can revoke a decision. The package then goes back to what the other decisions and policies say.',
    },
    {
      id: 'licenses.rules',
      title: 'Identification rules',
      shows: 'Rules that name the license of packages that do not declare one, for example all packages of one vendor.',
      read: 'A rule covers packages of today and of the future. Identified is how many it covers now. It only names the license: a policy still decides whether it is allowed.',
      act: 'License Auditors, Auditors and Admins can add a rule or delete one.',
    },
    {
      id: 'licenses.inventory-summary',
      title: 'Inventory in numbers',
      shows: 'How many packages are in use, and what needs a look.',
      read: 'A package that three projects use counts three times. A conflict means that two rules disagree, or that a rule names another license than the package does.',
      act: 'Select Curation conflicts or Reviews overdue to list those packages below.',
    },
    {
      id: 'licenses.inventory-obligations',
      title: 'Compliance obligations',
      shows: 'What the licenses in use ask of you, and for how many packages.',
      read: 'An obligation is a duty such as naming the author or sharing your changes. Point at one to read what it means.',
      act: 'Select one to list its packages below. Select it again to clear the filter.',
    },
    {
      id: 'licenses.inventory-filters',
      title: 'Inventory filters',
      shows: 'Ways to narrow the inventory by package, license, project, obligation or curation.',
      read: 'Curation is a decision in the repository that corrects or confirms a license.',
      act: 'Search for a license to see everything that uses it.',
    },
    {
      id: 'licenses.inventory-table',
      title: 'Packages and their licenses',
      shows: 'Each package per project, with its license, obligations and curation.',
      read: 'This is evidence only. It never changes a finding, a score or a policy.',
      act: 'Open a row for the curation details, or read the license text if a scan uploaded it.',
    },
  ],
}
