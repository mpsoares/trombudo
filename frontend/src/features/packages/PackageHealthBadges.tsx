import { useQuery } from '@tanstack/react-query'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Select } from '@/components/ui/select'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { formatDateTime } from '@/lib/format'

export type PackageHealthInfo = components['schemas']['PackageHealthInfo']
export type PackageHealthSignal = components['schemas']['PackageHealthSignal']
export type HealthFilterValue = '' | 'any' | 'deprecated' | 'unlisted' | 'abandoned' | 'typosquat'

export function usePackageHealthSettings() {
  return useQuery({
    queryKey: ['package-health', 'settings'],
    staleTime: 60_000,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/package-health/settings')
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load package health settings'))
      }
      return data
    },
  })
}

export function HealthFilterSelect({
  value,
  onChange,
}: {
  value: HealthFilterValue
  onChange: (value: HealthFilterValue) => void
}) {
  return (
    <Select
      aria-label="Filter by package health"
      value={value}
      onChange={(e) => onChange(e.target.value as HealthFilterValue)}
    >
      <option value="">All health</option>
      <option value="any">Any health issue</option>
      <option value="deprecated">Deprecated</option>
      <option value="unlisted">Unlisted</option>
      <option value="abandoned">Abandoned</option>
      <option value="typosquat">Typosquat</option>
    </Select>
  )
}

function buildHealthTooltip(health: PackageHealthInfo): string {
  const lines: string[] = []

  if (health.isDeprecated) {
    const reasons =
      health.deprecationReasons && health.deprecationReasons.length > 0
        ? ` (${health.deprecationReasons.join(', ')})`
        : ''
    const message = health.deprecationMessage ? `: ${health.deprecationMessage}` : ''
    lines.push(`Deprecated${reasons}${message}`)
    if (health.alternativePackage) {
      lines.push(`Alternative: ${health.alternativePackage}`)
    }
  }

  if (health.isUnlisted) {
    lines.push('Version is unlisted or unpublished on the public registry.')
  }

  if (health.isAbandoned) {
    const latest = health.latestVersion ? `latest ${health.latestVersion}` : 'latest release'
    const published = health.latestPublishedAt ? formatDateTime(health.latestPublishedAt) : 'unknown date'
    lines.push(`Abandoned (${latest}, published ${published})`)
  } else if (health.latestVersion || health.latestPublishedAt) {
    const latest = health.latestVersion ?? 'unknown'
    const published = health.latestPublishedAt ? ` (${formatDateTime(health.latestPublishedAt)})` : ''
    lines.push(`Latest version: ${latest}${published}`)
  }

  if (health.typosquatOf) {
    lines.push(`Typosquat: similar to ${health.typosquatOf}`)
  }

  if (health.registryStatus === 'NotFound') {
    lines.push('Not found on public registry (possibly a private feed).')
  } else if (health.registryStatus === 'VersionNotFound') {
    lines.push('Package exists on public registry, but this version was not found.')
  } else if (health.registryStatus === 'Error') {
    lines.push('Last registry health check failed; will retry automatically.')
  }

  lines.push(`Checked ${formatDateTime(health.checkedAt)}`)
  return lines.join('\n')
}

function signalBadgeClass(signal: PackageHealthSignal, health: PackageHealthInfo): string {
  switch (signal) {
    case 'Deprecated':
      return health.deprecationReasons?.includes('CriticalBugs')
        ? 'border-red-300 bg-red-50 text-red-800'
        : 'border-amber-300 bg-amber-50 text-amber-800'
    case 'Unlisted':
      return 'border-amber-300 bg-amber-50 text-amber-800'
    case 'Abandoned':
      return 'border-muted-foreground/30 bg-muted text-muted-foreground'
    case 'Typosquat':
      return 'border-red-300 bg-red-50 text-red-800'
  }
}

export function PackageHealthBadges({ health }: { health?: PackageHealthInfo | null }) {
  if (!health) {
    return <span className="text-xs text-muted-foreground">Not checked yet</span>
  }

  const tooltip = buildHealthTooltip(health)

  if (health.signals.length === 0) {
    const mutedLabel =
      health.registryStatus === 'NotFound'
        ? 'Not on public registry'
        : health.registryStatus === 'VersionNotFound'
          ? 'Version not on public registry'
          : health.registryStatus === 'Error'
            ? 'Health check failed'
            : 'Healthy'
    return (
      <span className="text-xs text-muted-foreground" title={tooltip}>
        {mutedLabel}
      </span>
    )
  }

  return (
    <div className="flex flex-wrap items-center gap-1" title={tooltip}>
      {health.signals.map((signal) => (
        <Badge key={signal} variant="outline" className={signalBadgeClass(signal, health)}>
          {signal}
        </Badge>
      ))}
    </div>
  )
}
