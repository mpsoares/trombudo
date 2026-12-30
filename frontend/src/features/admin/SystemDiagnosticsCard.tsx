import { useQuery } from '@tanstack/react-query'
import { Activity, ExternalLink, RefreshCw } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { useGitHubConnection, useGitHubSettings, useIntegrationProvider } from '@/features/integrations/use-integration-provider'
import { connectionState } from '@/features/integrations/github-settings'
import { formatDateTime, toNumber } from '@/lib/format'
import { Link } from '@/lib/router'
import { providerName } from '@/lib/work-items'

export function SystemDiagnosticsCard() {
  const auth = useAuth()

  const diagQuery = useQuery({
    queryKey: ['admin', 'diagnostics'],
    enabled: auth.isAdmin,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/admin/diagnostics')
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load system diagnostics'))
      }
      return data
    },
  })

  const d = diagQuery.data
  const samplingPct = d ? `${Math.round(toNumber(d.traceSamplingRatio) * 100)}%` : '—'
  const links = [
    { label: 'Logs', url: d?.links.logsUrl },
    { label: 'Traces', url: d?.links.tracesUrl },
    { label: 'Dashboards', url: d?.links.dashboardsUrl },
  ].filter((item): item is { label: string; url: string } => Boolean(item.url))

  return (
    <Card data-tour="admin.diagnostics">
      <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="space-y-1">
          <CardTitle className="flex items-center gap-2 text-base">
            <Activity className="h-4 w-4 text-primary" />
            System Health &amp; Observability
          </CardTitle>
          <CardDescription>
            Live liveness (<code className="font-mono">/healthz</code>), readiness (
            <code className="font-mono">/readyz</code>), OpenTelemetry OTLP exporter status, and external
            observability deep links.
          </CardDescription>
        </div>
        <Button
          type="button"
          size="sm"
          variant="outline"
          disabled={diagQuery.isFetching}
          onClick={() => void diagQuery.refetch()}
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Refresh
        </Button>
      </CardHeader>

      <CardContent className="space-y-4">
        {diagQuery.isPending && <p className="text-xs text-muted-foreground">Loading diagnostics…</p>}
        {diagQuery.isError && (
          <div role="alert" className="rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive">
            {diagQuery.error instanceof Error ? diagQuery.error.message : 'Failed to load diagnostics'}
          </div>
        )}

        {d && (
          <>
            <div className="grid gap-3 rounded-md border bg-muted/20 p-4 text-xs sm:grid-cols-2 lg:grid-cols-5">
              <div className="space-y-1">
                <p className="text-muted-foreground">Health Probes</p>
                <div className="flex flex-wrap items-center gap-1.5">
                  <Badge variant="outline" className="border-emerald-200 bg-emerald-50 text-emerald-700">
                    /healthz · {d.livenessStatus}
                  </Badge>
                  <Badge
                    variant="outline"
                    className={
                      d.readinessStatus === 'Ready'
                        ? 'border-emerald-200 bg-emerald-50 text-emerald-700'
                        : 'border-red-200 bg-red-50 text-red-700'
                    }
                  >
                    /readyz · {d.readinessStatus}
                  </Badge>
                </div>
              </div>

              <div className="space-y-1">
                <p className="text-muted-foreground">Service &amp; Version</p>
                <p className="font-mono font-medium">
                  {d.serviceName} <span className="text-muted-foreground">v{d.version}</span>
                </p>
                <p className="text-[11px] text-muted-foreground">
                  Env: {d.environment} · DB: {d.databaseStatus}
                </p>
              </div>

              <div className="space-y-1">
                <p className="text-muted-foreground">OTLP Exporter</p>
                <div className="flex flex-wrap items-center gap-1.5">
                  <Badge variant={d.otlpEnabled ? 'outline' : 'secondary'}>
                    {d.otlpEnabled ? 'Enabled' : 'Disabled'}
                  </Badge>
                  <span className="text-[11px] text-muted-foreground">Sampling: {samplingPct}</span>
                </div>
                {d.otlpEndpointHost && (
                  <p className="truncate font-mono text-[11px] text-muted-foreground">{d.otlpEndpointHost}</p>
                )}
              </div>

              <div className="space-y-1">
                <p className="text-muted-foreground">Outbox Backlog</p>
                <p className="font-medium">
                  {toNumber(d.outboxPendingCount)} pending ·{' '}
                  <span className={toNumber(d.outboxDeadLetterCount) > 0 ? 'text-destructive' : ''}>
                    {toNumber(d.outboxDeadLetterCount)} dead-letter
                  </span>
                </p>
                <Link to="/admin/operations" className="text-[11px] text-primary hover:underline">
                  Inspect in Operations
                </Link>
              </div>

              <ProviderStatus />
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="flex flex-wrap items-center gap-2">
                {links.length > 0 ? (
                  links.map((item) => (
                    <a
                      key={item.label}
                      href={item.url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex h-8 items-center gap-1.5 rounded-md border bg-background px-3 font-medium hover:bg-accent hover:text-accent-foreground"
                    >
                      {item.label}
                      <ExternalLink className="h-3.5 w-3.5" />
                    </a>
                  ))
                ) : (
                  <span className="text-muted-foreground">
                    Set <code className="font-mono">OBSERVABILITY_LOGS_URL</code>,{' '}
                    <code className="font-mono">OBSERVABILITY_TRACES_URL</code>, or{' '}
                    <code className="font-mono">OBSERVABILITY_DASHBOARDS_URL</code> to display external deep links.
                  </span>
                )}
              </div>
              <span className="text-[11px] text-muted-foreground">Checked {formatDateTime(d.timestampUtc)}</span>
            </div>
          </>
        )}
      </CardContent>
    </Card>
  )
}

const CONNECTION_TEXT = {
  unconfigured: 'Not connected',
  checking: 'Checking the connection…',
  inaccessible: 'Connection failed',
  suspended: 'Installation suspended',
  limited: 'Permissions missing',
  ready: 'Connected',
}

function ProviderStatus() {
  const provider = useIntegrationProvider()
  const settings = useGitHubSettings()
  const connected = settings.data?.connected === true
  const connection = useGitHubConnection(connected)
  const current = provider.data?.provider
  const state = connectionState(connected, connection)
  const problem = current === 'GitHub' ? !['ready', 'checking'].includes(state) : current === 'AzureDevOps' && !provider.data?.azureDevOpsConfigured
  const detail = current === 'GitHub' ? (settings.data ? CONNECTION_TEXT[state] : null)
    : current === 'AzureDevOps' ? (provider.data?.azureDevOpsConfigured ? 'Configured' : 'Not configured')
    : 'No tickets or comments are sent'
  return (
    <div className="space-y-1">
      <p className="text-muted-foreground">Ticket provider</p>
      <p className="font-medium">{provider.isError ? 'Unknown' : current ? providerName(current) : '…'}</p>
      {current && detail && <p className={problem ? 'text-[11px] text-destructive' : 'text-[11px] text-muted-foreground'}>{detail}</p>}
    </div>
  )
}
