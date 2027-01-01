import { AdminAiReviewSection } from './AdminAiReviewSection'
import { Lock } from 'lucide-react'
import { Card, CardContent } from '@/components/ui/card'
import { AdminAccessSection } from '@/features/admin/AdminAccessSection'
import { AdminCompanySection } from '@/features/admin/AdminCompanySection'
import { AdminFeedsSection } from '@/features/admin/AdminFeedsSection'
import { AdminIntegrationsSection } from '@/features/admin/AdminIntegrationsSection'
import { AdminOperationsSection } from '@/features/admin/AdminOperationsSection'
import { AdminProjectsSection } from '@/features/admin/AdminProjectsSection'
import { ADMIN_SECTIONS } from '@/features/admin/admin-sections'
import { moduleVisible } from '@/lib/modules'
import { useAuth } from '@/lib/auth-context'
import { Link, type AdminSection } from '@/lib/router'
import { cn } from '@/lib/utils'

export function AdminConsolePage({ section }: { section: AdminSection }) {
  const auth = useAuth()

  if (!auth.isAdmin) {
    return (
      <Card>
        <CardContent className="flex flex-col items-center justify-center gap-3 py-14 text-center">
          <Lock className="h-10 w-10 text-muted-foreground/60" />
          <p className="text-base font-semibold">Admin Role Required</p>
          <p className="max-w-md text-sm text-muted-foreground">
            The Admin Console is restricted to users with the <strong>Admin</strong> role.
            {auth.devAuthEnabled
              ? ' Switch to Admin using the Dev Role switcher in the top bar.'
              : ''}
          </p>
          <Link
            to="/dashboard"
            className="mt-1 inline-flex h-9 items-center rounded-md border bg-background px-3 text-xs font-medium hover:bg-accent hover:text-accent-foreground"
          >
            Back to Dashboard
          </Link>
        </CardContent>
      </Card>
    )
  }

  return (
    <div className="space-y-6">
      {/* Compact section strip only on mobile viewports where the left sidebar is hidden */}
      <nav aria-label="Admin sections" className="flex gap-1.5 overflow-x-auto pb-1 md:hidden">
        {ADMIN_SECTIONS.filter((tab) => moduleVisible(auth.config, tab.id)).map((tab) => {
          const Icon = tab.icon
          const active = tab.id === section
          return (
            <Link
              key={tab.id}
              to={tab.to}
              aria-current={active ? 'page' : undefined}
              className={cn(
                'inline-flex shrink-0 items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-xs font-medium transition-colors',
                active
                  ? 'border-primary bg-primary text-primary-foreground'
                  : 'border-border bg-card text-muted-foreground hover:bg-accent hover:text-accent-foreground',
              )}
            >
              <Icon className="h-3.5 w-3.5 shrink-0" />
              <span>{tab.label}</span>
            </Link>
          )
        })}
      </nav>

      {section === 'ai-review' && <AdminAiReviewSection />}
      {section === 'company' && auth.config?.disabledModules && (
        <p className="rounded-md border p-4 text-sm">
          Modules disabled by the Operator (read-only): {auth.config.disabledModules.join(', ') || 'None'}
        </p>
      )}
      {section === 'company' && <AdminCompanySection />}
      {section === 'access' && <AdminAccessSection />}
      {section === 'projects' && <AdminProjectsSection />}
      {section === 'feeds' && <AdminFeedsSection />}
      {section === 'operations' && <AdminOperationsSection />}
      {section === 'integrations' && <AdminIntegrationsSection />}
    </div>
  )
}
