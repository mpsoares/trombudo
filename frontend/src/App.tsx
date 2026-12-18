import { useEffect } from 'react'
import { UsersPage } from '@/features/admin/UsersPage'
import { ChangePasswordPage } from '@/features/auth/ChangePasswordPage'
import { LoginPage } from '@/features/auth/LoginPage'
import { SlaPage } from '@/features/sla/SlaPage'
import { SlaSettingsPage } from '@/features/sla/SlaSettingsPage'
import { WarRoomPage } from '@/features/findings/WarRoomPage'
import { DependencySprawlPage } from '@/features/upgrades/DependencySprawlPage'
import { UpgradeCampaignsPage } from '@/features/upgrades/UpgradeCampaignsPage'
import { AppShell } from '@/components/layout/AppShell'
import { AuditLogsPage } from '@/features/audit/AuditLogsPage'
import { ExecutiveDashboardPage } from '@/features/dashboard/ExecutiveDashboardPage'
import { GlobalFindingsPage } from '@/features/findings/GlobalFindingsPage'
import { IntegrationsSettingsPage } from '@/features/integrations/IntegrationsSettingsPage'
import { LicensesPage } from '@/features/licenses/LicensesPage'
import { PackageSearchPage } from '@/features/packages/PackageSearchPage'
import { ProjectDetailPage } from '@/features/projects/ProjectDetailPage'
import { ProjectsDashboardPage } from '@/features/projects/ProjectsDashboardPage'
import { ReportsCenterPage } from '@/features/reports/ReportsCenterPage'
import { SuppressionsPage } from '@/features/suppressions/SuppressionsPage'
import { AuthProvider, useAuth } from '@/lib/auth-context'
import { RouterProvider, useRouter } from '@/lib/router'

function ActivePage() {
  const { route } = useRouter()

  switch (route.page) {
    case 'login':
    case 'change-password':
      return null
    case 'admin-users':
      return <UsersPage />
    case 'sla':
      return <SlaPage />
    case 'dashboard':
      return <ExecutiveDashboardPage />
    case 'findings':
      return <GlobalFindingsPage />
    case 'war-room':
      return <WarRoomPage />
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
    case 'integrations':
      return <IntegrationsSettingsPage />
  }
}

/**
 * Decides what to show before the portal itself: the login page when nobody is signed in, the forced password change
 * for a temporary password, otherwise the portal. The server enforces both rules too; this is only the friendly path.
 */
function AuthGate() {
  const auth = useAuth()
  const { route, pathname, navigate } = useRouter()

  const target =
    auth.status === 'unauthenticated'
      ? route.page === 'login'
        ? null
        : `/login${pathname === '/' || pathname === '/dashboard' ? '' : `?next=${encodeURIComponent(pathname)}`}`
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
