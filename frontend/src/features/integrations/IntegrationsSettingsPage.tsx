import { AdminConsolePage } from '@/features/admin/AdminConsolePage'

/**
 * Compatibility wrapper for `/integrations`. Renders the unified Admin Console's Integrations & System section.
 */
export function IntegrationsSettingsPage() {
  return <AdminConsolePage section="integrations" />
}
