import type { Tour } from '@/features/tour/tour-types'

export const complianceTour: Tour = {
  about: 'Which vulnerabilities of your projects are known to be exploited, so that someone can assess them promptly.',
  steps: [
    {
      id: 'compliance.signals',
      title: 'Exploited vulnerabilities',
      shows: 'Each vulnerability that the CISA catalogue lists as exploited, once per project, with the packages it affects and when the portal noticed.',
      read: 'An entry stays after the finding is resolved. First check marks what was already listed when the portal looked for the first time. A suppressed finding shows why it was accepted.',
      act: 'Open a finding to see where the package is used. Then decide with your team whether your own product was attacked. In the EU, that can start a deadline of 24 hours.',
    },
  ],
}
