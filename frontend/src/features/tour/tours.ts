import type { AppRoute } from '@/lib/router'
import type { Tour, TourStep } from './tour-types.ts'
import { adminTours } from '../admin/admin.tour.ts'
import { aiReviewsTour } from '../ai-reviews/ai-reviews.tour.ts'
import { auditTour } from '../audit/audit.tour.ts'
import { complianceTour } from '../compliance/compliance.tour.ts'
import { dashboardTour } from '../dashboard/dashboard.tour.ts'
import { findingsTour } from '../findings/findings.tour.ts'
import { warRoomTour } from '../findings/war-room.tour.ts'
import { licensesTour } from '../licenses/licenses.tour.ts'
import { notificationsTour } from '../notifications/notifications.tour.ts'
import { packagesTour } from '../packages/packages.tour.ts'
import { projectDetailTour, projectsTour } from '../projects/projects.tour.ts'
import { reportsTour } from '../reports/reports.tour.ts'
import { slaSettingsTour, slaTour } from '../sla/sla.tour.ts'
import { suppressionsTour } from '../suppressions/suppressions.tour.ts'
import { campaignsTour, sprawlTour } from '../upgrades/upgrades.tour.ts'
import { watchlistTour } from '../watchlist/watchlist.tour.ts'

/** The banner shows on several pages, and only when the data is not current. */
const dataBannerStep: TourStep = {
  id: 'vulnerability-data',
  title: 'Vulnerability data is not current',
  shows: 'A warning that the portal has not checked its packages against the latest advisories.',
  read: 'Until this is solved, new vulnerabilities can be missing, so low numbers mean little.',
  act: 'Ask an Admin to check the background jobs. Admins find a link in the banner.',
}

const withBanner = (tour: Tour): Tour => ({ ...tour, steps: [dataBannerStep, ...tour.steps] })

/** Every page must be listed, so a new page does not compile without a tour. Null is for pages without anything to explain. */
const PAGE_TOURS: Record<Exclude<AppRoute['page'], 'admin'>, Tour | null> = {
  login: null,
  'change-password': null,
  'email-settings': null,
  'personal-tokens': null,
  'forgot-password': null,
  'set-password': null,
  about: null,
  'not-found': null,
  dashboard: withBanner(dashboardTour),
  sla: withBanner(slaTour),
  findings: withBanner(findingsTour),
  'war-room': withBanner(warRoomTour),
  watchlist: watchlistTour,
  'ai-reviews': aiReviewsTour,
  sprawl: sprawlTour,
  campaigns: withBanner(campaignsTour),
  reports: withBanner(reportsTour),
  projects: withBanner(projectsTour),
  'project-detail': withBanner(projectDetailTour),
  packages: withBanner(packagesTour),
  licenses: licensesTour,
  'sla-settings': slaSettingsTour,
  suppressions: suppressionsTour,
  audit: auditTour,
  compliance: withBanner(complianceTour),
  notifications: notificationsTour,
}

export const allTours: readonly Tour[] = [...Object.values(PAGE_TOURS).filter((tour) => tour !== null), ...Object.values(adminTours)]

export function tourFor(route: AppRoute): Tour | null {
  return route.page === 'admin' ? adminTours[route.section] : PAGE_TOURS[route.page]
}

/** What the browser remembers as taken. Tabs with their own address count on their own, because each explains other sections. */
export function tourKey(route: AppRoute, search: string): string {
  if (route.page === 'admin') return `admin.${route.section}`
  if (route.page === 'project-detail' && route.reviewId) return 'project-detail.ai-review-detail'
  if (route.page === 'project-detail') return `project-detail.${new URLSearchParams(search).get('tab') ?? 'overview'}`
  if (route.page === 'compliance') {
    const params = new URLSearchParams(search)
    return `compliance.${params.has('case') ? 'case' : (params.get('tab') ?? 'signals')}`
  }
  return route.page
}
