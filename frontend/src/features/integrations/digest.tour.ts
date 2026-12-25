import type { TourStep } from '@/features/tour/tour-types'

/** The digest card is on the Reports page and in the Admin Console. */
export const digestStep: TourStep = {
  id: 'digest',
  title: 'Weekly Executive Digest',
  shows: 'A short summary of the whole organization, kept in the portal as a notification.',
  read: 'It holds the grade, open and overdue findings, recent fixes and stale projects. Nothing is sent by e-mail or chat.',
  act: 'Admins can record a snapshot now, and set after how many days a project counts as stale. The weekly run itself is a background job, switched on in the server settings.',
}
