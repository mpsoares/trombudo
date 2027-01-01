import { useEffect } from 'react'
import { AdminConsolePage } from '@/features/admin/AdminConsolePage'
import { AboutPage } from '@/features/about/AboutPage'
import { PersonalTokensPage } from '@/features/account/PersonalTokensPage'
import { AiReviewTriagePage } from '@/features/ai-reviews/AiReviewTriagePage'
import { ChangePasswordPage } from '@/features/auth/ChangePasswordPage'
import { EmailSettingsPage } from '@/features/auth/EmailSettingsPage'
import { ForgotPasswordPage } from '@/features/auth/ForgotPasswordPage'
import { LoginPage } from '@/features/auth/LoginPage'
import { SetPasswordPage } from '@/features/auth/SetPasswordPage'
import { SlaPage } from '@/features/sla/SlaPage'
import { SlaSettingsPage } from '@/features/sla/SlaSettingsPage'
import { WarRoomPage } from '@/features/findings/WarRoomPage'
import { DependencySprawlPage } from '@/features/upgrades/DependencySprawlPage'
import { UpgradeCampaignsPage } from '@/features/upgrades/UpgradeCampaignsPage'
import { moduleVisible } from '@/lib/modules'
import { AppShell } from '@/components/layout/AppShell'
import { AuditLogsPage } from '@/features/audit/AuditLogsPage'
import { CompliancePage } from '@/features/compliance/CompliancePage'
import { ExecutiveDashboardPage } from '@/features/dashboard/ExecutiveDashboardPage'
import { GlobalFindingsPage } from '@/features/findings/GlobalFindingsPage'
import { LicensesPage } from '@/features/licenses/LicensesPage'
import { PackageSearchPage } from '@/features/packages/PackageSearchPage'
import { ProjectDetailPage } from '@/features/projects/ProjectDetailPage'
import { ProjectsDashboardPage } from '@/features/projects/ProjectsDashboardPage'
import { NotificationsPage } from '@/features/notifications/NotificationsPage'
import { ReportsCenterPage } from '@/features/reports/ReportsCenterPage'
import { SuppressionsPage } from '@/features/suppressions/SuppressionsPage'
import { WatchlistPage } from '@/features/watchlist/WatchlistPage'
import { AuthProvider, useAuth } from '@/lib/auth-context'
import { Link, RouterProvider, useRouter } from '@/lib/router'

function NotFoundPage() {
  const { pathname } = useRouter()
  return (
    <div className="space-y-3 py-16 text-center text-sm">
      <h2 className="text-lg font-semibold">This page does not exist</h2>
      <p className="text-muted-foreground">
        Nothing is at <code className="break-all font-mono">{pathname}</code>. The link may be old or mistyped.
      </p>
      <Link to="/dashboard" className="text-primary underline underline-offset-2">Go to the dashboard</Link>
    </div>
  )
}

function ActivePage() {
  const { route } = useRouter()
  const { config } = useAuth()
  if (!moduleVisible(config, route.page === 'admin' ? route.section : route.page))
    return <p role="status">This module is unavailable for this installation.</p>

  switch (route.page) {
    case 'login':
    case 'change-password':
    case 'email-settings':
      return null
    case 'personal-tokens':
      return <PersonalTokensPage />
    case 'admin':
      return <AdminConsolePage section={route.section} />
    case 'sla':
      return <SlaPage />
    case 'dashboard':
      return <ExecutiveDashboardPage />
    case 'findings':
      return <GlobalFindingsPage />
    case 'war-room':
      return <WarRoomPage />
    case 'watchlist':
      return <WatchlistPage />
    case 'ai-reviews':
      return <AiReviewTriagePage />
    case 'sprawl':
      return <DependencySprawlPage />
    case 'campaigns':
      return <UpgradeCampaignsPage />
    case 'reports':
      return <ReportsCenterPage />
    case 'projects':
      return <ProjectsDashboardPage />
    case 'project-detail':
      return <ProjectDetailPage projectId={route.projectId} />
    case 'packages':
      return <PackageSearchPage />
    case 'licenses':
      return <LicensesPage />
    case 'sla-settings':
      return <SlaSettingsPage />
    case 'suppressions':
      return <SuppressionsPage />
    case 'audit':
      return <AuditLogsPage />
    case 'compliance':
      return <CompliancePage />
    case 'notifications':
      return <NotificationsPage />
    case 'about':
      return <AboutPage />
    case 'not-found':
      return <NotFoundPage />
  }
}

/**
 * Decides what to show before the portal itself: the login page when nobody is signed in, the forced password change
 * for a temporary password, otherwise the portal. The server enforces both rules too; this is only the friendly path.
 */
function AuthGate() {
  const auth = useAuth()
  const { route, pathname, search, navigate } = useRouter()

  // These work with and without a session, for example when somebody else is signed in on this computer.
  const isPublic = route.page === 'forgot-password' || route.page === 'set-password'

  const target = isPublic
    ? null
    : auth.status === 'unauthenticated'
      ? route.page === 'login'
        ? null
        : `/login${pathname === '/' || pathname === '/dashboard' ? '' : `?next=${encodeURIComponent(pathname + search)}`}`
      : auth.status === 'authenticated'
        ? auth.mustChangePassword
          ? route.page === 'change-password'
            ? null
            : '/change-password'
          : route.page === 'login'
            ? '/dashboard'
            : null
        : null

  useEffect(() => {
    if (target) {
      navigate(target, { replace: true })
    }
  }, [target, navigate])

  if (route.page === 'forgot-password') return <ForgotPasswordPage />
  if (route.page === 'set-password') return <SetPasswordPage />

  if (auth.status === 'loading' || target) {
    return <p className="p-8 text-sm text-muted-foreground">Loading…</p>
  }

  if (auth.status === 'error') {
    return (
      <div className="mx-auto mt-24 max-w-md space-y-3 p-4 text-sm">
        <p role="alert" className="rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-destructive">
          {auth.errorMessage ?? 'Could not load your session.'}
        </p>
        <button className="underline" onClick={() => void auth.refreshSession()}>
          Try again
        </button>
      </div>
    )
  }

  if (route.page === 'login') return <LoginPage />
  if (route.page === 'change-password') return <ChangePasswordPage />
  if (route.page === 'email-settings') return <EmailSettingsPage />

  return (
    <AppShell>
      <ActivePage />
    </AppShell>
  )
}

export function App() {
  return (
    <RouterProvider>
      <AuthProvider>
        <AuthGate />
      </AuthProvider>
    </RouterProvider>
  )
}
