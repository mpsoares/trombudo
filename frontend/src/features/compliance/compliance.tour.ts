import type { Tour } from '@/features/tour/tour-types'

export const complianceTour: Tour = {
  about: 'What the EU Cyber Resilience Act asks of you when a product is attacked: what to look at, what to decide and by when to report.',
  steps: [
    {
      id: 'compliance.tabs',
      title: 'Views',
      shows: 'Exploited vulnerabilities to look at, the cases about them, the products that your company sells, and the versions of them.',
      read: 'Work goes from left to right: a vulnerability is noticed, and someone opens a case for the product that contains it.',
      act: 'Start with Products when the list is empty. An Admin fills it in.',
    },
    {
      id: 'compliance.signals',
      title: 'Exploited vulnerabilities',
      shows: 'Each vulnerability that the CISA catalogue lists as exploited, once per project, with the packages and releases it affects and the cases about it.',
      read: 'Not assessed means that a product in scope has no case for it, or that the project is in no product. First check marks what was already listed when the portal looked for the first time.',
      act: 'Open a case for each product, and decide there whether your own product was attacked. In the EU, that can start a deadline of 24 hours.',
    },
    {
      id: 'compliance.cases',
      title: 'Cases',
      shows: 'Open cases, with the one whose deadline comes first at the top.',
      read: 'None running means that nobody decided yet, that nothing has to be reported, or that a report waits for something else.',
      act: 'Open the first one. Also open a case by hand for an attack that no list knows of.',
    },
    {
      id: 'compliance.case',
      title: 'The case and its next deadline',
      shows: 'What the case is about, and how much time is left for the next report.',
      read: 'The deadline is shown in your time zone. The reporting platform has its own counter, which can differ.',
      act: 'Send the report on the platform before the time is over. Close the case when every step is done.',
    },
    {
      id: 'compliance.decision',
      title: 'Decision',
      shows: 'Whether this has to be reported, why, and since when the company was aware of it.',
      read: 'Beside it is what the portal knows about the vulnerability in this product. It cannot see whether someone attacked you.',
      act: 'Decide with your security and legal teams. When the time was wrong, correct it, and the deadlines follow.',
    },
    {
      id: 'compliance.steps',
      title: 'Steps',
      shows: 'The three reports to the authorities, and who else has to be told.',
      read: 'The final report waits until there is a fix or, for an incident, until the 72-hour notification was sent.',
      act: 'Prepare the text, copy it into the platform, then record the time and the reference here.',
    },
    {
      id: 'compliance.history',
      title: 'History',
      shows: 'Who changed what and when, with the old values.',
      read: 'It cannot be edited. A correction needs a reason, which is shown here.',
      act: 'Use it when an authority asks how you decided.',
    },
    {
      id: 'compliance.products',
      title: 'Products',
      shows: 'What your company sells, the projects it is built from, and the EU countries where it is available.',
      read: 'A product that nobody decided on is treated as in scope. One with cases or releases cannot be deleted.',
      act: 'Put every project that you ship into a product. Otherwise its exploited vulnerabilities stay unassessed. Download the evidence report when an authority asks what you did.',
    },
    {
      id: 'compliance.releases',
      title: 'Releases',
      shows: 'The versions of a product that you sold, what each one contained, its known vulnerabilities, and until when you support it.',
      read: 'The number of vulnerabilities is about the packages that the product runs with. Those of dev and test packages are counted apart. Has gaps means that the list of packages was not complete when the release was created. The SHA-256 proves that an SBOM is still the same file.',
      act: 'Create a release for each version that you ship, and download its SBOM when a customer or an authority asks. When a vulnerability in one is exploited, it appears under Exploited vulnerabilities.',
    },
  ],
}
