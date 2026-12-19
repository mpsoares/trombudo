import { Activity, FolderGit2, Lock, Plug, Radio, ShieldCheck } from 'lucide-react'
import { Card, CardContent } from '@/components/ui/card'
import { AdminAccessSection } from '@/features/admin/AdminAccessSection'
import { AdminFeedsSection } from '@/features/admin/AdminFeedsSection'
import { AdminIntegrationsSection } from '@/features/admin/AdminIntegrationsSection'
import { AdminOperationsSection } from '@/features/admin/AdminOperationsSection'
import { AdminProjectsSection } from '@/features/admin/AdminProjectsSection'
import { useAuth } from '@/lib/auth-context'
import { Link, type AdminSection } from '@/lib/router'
import { cn } from '@/lib/utils'

interface AdminTab {
  id: AdminSection
  label: string
  description: string
  to: string
  icon: typeof ShieldCheck
}

const ADMIN_TABS: AdminTab[] = [
  {
    id: 'access',
    label: 'Access & Identity',
    description: 'Local accounts and pipeline API keys',
    to: '/admin/access',
    icon: ShieldCheck,
  },
  {
    id: 'projects',
    label: 'Repositories & Projects',
    description: 'Projects, groups, branches, and badges',
    to: '/admin/projects',
    icon: FolderGit2,
  },
  {
    id: 'feeds',
    label: 'Data Sources & Feeds',
    description: 'FeedSync status and advisory credentials',
    to: '/admin/feeds',
    icon: Radio,
  },
  {
    id: 'operations',
    label: 'Operations',
    description: 'Background jobs, run history, and outbox',
    to: '/admin/operations',
    icon: Activity,
  },
  {
    id: 'integrations',
    label: 'Integrations & System',
    description: 'Azure DevOps, digest schedule, and audit log',
    to: '/admin/integrations',
    icon: Plug,
  },
]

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
    <div className="grid gap-6 lg:grid-cols-[240px_minmax(0,1fr)]">
      {/* Section sidebar / responsive tabs */}
      <aside aria-label="Admin sections">
        <nav className="flex gap-1.5 overflow-x-auto pb-1 lg:sticky lg:top-20 lg:flex-col lg:overflow-visible lg:pb-0">
          {ADMIN_TABS.map((tab) => {
            const Icon = tab.icon
            const active = tab.id === section
            return (
              <Link
                key={tab.id}
                to={tab.to}
                aria-current={active ? 'page' : undefined}
                className={cn(
                  'flex shrink-0 items-start gap-2.5 rounded-md border px-3 py-2.5 text-left transition-colors lg:w-full',
                  active
                    ? 'border-primary bg-primary text-primary-foreground shadow-xs'
                    : 'border-transparent bg-card text-muted-foreground hover:border-border hover:bg-accent hover:text-accent-foreground',
                )}
              >
                <Icon className="mt-0.5 h-4 w-4 shrink-0" />
                <span className="min-w-0">
                  <span className="block text-sm font-medium leading-tight">{tab.label}</span>
                  <span
                    className={cn(
                      'mt-0.5 hidden text-[11px] leading-snug lg:block',
                      active ? 'text-primary-foreground/80' : 'text-muted-foreground',
                    )}
                  >
                    {tab.description}
                  </span>
                </span>
              </Link>
            )
          })}
        </nav>
      </aside>

      {/* Active section panel */}
      <section className="min-w-0">
        {section === 'access' && <AdminAccessSection />}
        {section === 'projects' && <AdminProjectsSection />}
        {section === 'feeds' && <AdminFeedsSection />}
        {section === 'operations' && <AdminOperationsSection />}
        {section === 'integrations' && <AdminIntegrationsSection />}
      </section>
    </div>
  )
}
