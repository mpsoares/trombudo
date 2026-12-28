import type { Tour } from '@/features/tour/tour-types'

export const notificationsTour: Tour = {
  about: 'What happened in the last 30 days that may need your attention.',
  steps: [
    {
      id: 'notifications.list',
      title: 'Notifications',
      shows: 'Deadlines that come close or have passed, new serious risks, suppressions that need a look, and recorded digests. At most 100.',
      read: 'New marks what you had not seen before. Events of the same kind, project and day share one entry. Auditors and Admins also see suppression requests that they can decide on. All of them but License Auditors see the legal deadlines of cases.',
      act: 'Select an entry to open what it is about. Only legal deadlines are also sent by e-mail, so look at the bell in the header now and then.',
    },
  ],
}
