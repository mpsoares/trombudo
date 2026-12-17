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
import { AuthProvider } from '@/lib/auth-context'
import { RouterProvider, useRouter } from '@/lib/router'

function ActivePage() {
  const { route } = useRouter()

  switch (route.page) {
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

export function App() {
  return (
    <RouterProvider>
      <AuthProvider>
        <AppShell>
          <ActivePage />
        </AppShell>
      </AuthProvider>
    </RouterProvider>
  )
}
