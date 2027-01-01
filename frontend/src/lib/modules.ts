import type { AuthConfig } from '@/lib/auth-context'

export function moduleVisible(config: AuthConfig | null, route: string) {
  const page = route.replace(/^\//, '')
  const key = page === 'ai-reviews' ? 'ai-triage'
    : page === 'sla-settings' || page === 'settings/sla' ? 'sla'
    : page.replace(/^admin\//, '')
  return !config?.disabledModules?.includes(key)
}
