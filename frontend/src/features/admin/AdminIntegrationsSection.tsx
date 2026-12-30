import { ArrowRight, History } from 'lucide-react'
import { Card, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { SystemDiagnosticsCard } from '@/features/admin/SystemDiagnosticsCard'
import { AzureDevOpsCard } from '@/features/integrations/AzureDevOpsCard'
import { EmailContactsCard } from '@/features/integrations/EmailContactsCard'
import { ExecutiveDigestCard } from '@/features/integrations/ExecutiveDigestCard'
import { GitHubCard } from '@/features/integrations/GitHubCard'
import { GitHubProjectsCard } from '@/features/integrations/GitHubProjectsCard'
import { IntegrationProviderCard } from '@/features/integrations/IntegrationProviderCard'
import { Link } from '@/lib/router'

export function AdminIntegrationsSection() {
  return (
    <div className="space-y-6">
      <SystemDiagnosticsCard />
      <IntegrationProviderCard />
      <AzureDevOpsCard />
      <GitHubCard />
      <GitHubProjectsCard />
      <EmailContactsCard />
      <ExecutiveDigestCard />

      <Card data-tour="admin.audit">
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="space-y-1">
            <CardTitle className="flex items-center gap-2 text-base">
              <History className="h-4 w-4 text-primary" />
              Audit Logs
            </CardTitle>
            <CardDescription>
              Inspect the append-only audit trail for user management, API key lifecycle,
              integration updates, manual job runs (<code className="font-mono">Admin.JobRunRequested</code>),
              and dead-letter retries (<code className="font-mono">Admin.OutboxRetried</code>).
            </CardDescription>
          </div>
          <Link
            to="/audit"
            className="inline-flex h-9 shrink-0 items-center gap-1.5 rounded-md border bg-background px-3 text-xs font-medium hover:bg-accent hover:text-accent-foreground"
          >
            Open Audit Logs
            <ArrowRight className="h-3.5 w-3.5" />
          </Link>
        </CardHeader>
      </Card>
    </div>
  )
}
