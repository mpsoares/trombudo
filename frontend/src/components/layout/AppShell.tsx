import { useEffect, useState, type ReactNode } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  Activity,
  ChevronDown,
  ChevronRight,
  Eye,
  Timer,
  Radar,
  FileBarChart2,
  FileCheck2,
  FolderGit2,
  History,
  Inbox,
  Info,
  KeyRound,
  LogOut,
  Mail,
  Layers,
  LayoutDashboard,
  ListChecks,
  PackageSearch,
  Scale,
  Settings,
  ShieldAlert,
  ShieldCheck,
  UserCheck,
} from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Select } from '@/components/ui/select'
import { ADMIN_SECTIONS } from '@/features/admin/admin-sections'
import { NotificationBell } from '@/features/notifications/NotificationBell'
import { useProject } from '@/features/projects/useProject'
import { TourButton } from '@/features/tour/TourButton'
import { VulnerabilityDataBadge, VulnerabilityDataBanner } from '@/features/scanning/VulnerabilityDataStatus'
import { apiClient } from '@/lib/api-client'
import type { DevRole } from '@/lib/auth'
import { moduleVisible } from '@/lib/modules'
import { useAuth } from '@/lib/auth-context'
import { RegionalPreferences, useRegionalDefaults } from './RegionalPreferences'
import { ROLE_LABELS, roleLabel, USER_ROLES } from '@/lib/roles'
import { Link, useRouter, type AppRoute } from '@/lib/router'
import { cn } from '@/lib/utils'

interface NavItem {
  label: string
  to: string
  match: (route: AppRoute) => boolean
  icon: typeof FolderGit2
  /** Only shown to those who decide on security, or to any auditor. */
  area?: 'appsec' | 'any'
  aiTriageOnly?: boolean
  adminOnly?: boolean
  /** Only shown when the server accepts local sign-in (AUTH_MODE Local or Hybrid). */
  localAuthOnly?: boolean
}

const POSTURE_NAV: NavItem[] = [
  {
    label: 'Executive Dashboard',
    to: '/dashboard',
    match: (r) => r.page === 'dashboard',
    icon: LayoutDashboard,
  },
  {
    label: 'SLA Analytics',
    to: '/sla',
    match: (r) => r.page === 'sla',
    icon: Activity,
  },
  {
    label: 'Findings Inbox',
    to: '/findings',
    match: (r) => r.page === 'findings',
    icon: Inbox,
  },
  {
    label: 'Zero-Day War Room',
    to: '/war-room',
    match: (r) => r.page === 'war-room',
    icon: Radar,
  },
  {
    label: 'Product Watchlist',
    to: '/watchlist',
    match: (r) => r.page === 'watchlist',
    icon: Eye,
  },
  {
    label: 'AI Review Triage',
    to: '/ai-reviews',
    match: (r) => r.page === 'ai-reviews',
    icon: ShieldCheck,
    aiTriageOnly: true,
  },
  {
    label: 'Reports Center',
    to: '/reports',
    match: (r) => r.page === 'reports',
    icon: FileBarChart2,
  },
]

const INVENTORY_NAV: NavItem[] = [
  {
    label: 'Projects',
    to: '/projects',
    match: (r) => r.page === 'projects' || r.page === 'project-detail',
    icon: FolderGit2,
  },
  {
    label: 'Package Search',
    to: '/packages',
    match: (r) => r.page === 'packages',
    icon: PackageSearch,
  },
  {
    label: 'Dependency Sprawl',
    to: '/sprawl',
    match: (r) => r.page === 'sprawl',
    icon: Layers,
  },
  {
    label: 'Upgrade Campaigns',
    to: '/campaigns',
    match: (r) => r.page === 'campaigns',
    icon: ListChecks,
  },
]

const GOVERNANCE_NAV: NavItem[] = [
  {
    label: 'License Policies',
    to: '/licenses',
    match: (r) => r.page === 'licenses',
    icon: FileCheck2,
  },
  {
    label: 'SLA Policies',
    to: '/settings/sla',
    match: (r) => r.page === 'sla-settings',
    icon: Timer,
  },
  {
    label: 'Suppressions',
    to: '/suppressions',
    match: (r) => r.page === 'suppressions',
    icon: ShieldAlert,
  },
  {
    label: 'Compliance',
    to: '/compliance',
    match: (r) => r.page === 'compliance',
    icon: Scale,
    area: 'appsec',
  },
  {
    label: 'Audit Logs',
    to: '/audit',
    match: (r) => r.page === 'audit',
    icon: History,
    area: 'any',
  },
]

const ADMIN_NAV: NavItem[] = [
  {
    label: 'Admin Console',
    to: '/admin',
    match: (r) => r.page === 'admin',
    icon: Settings,
    adminOnly: true,
  },
]

const PAGE_TITLES: Record<AppRoute['page'], string> = {
  login: 'Sign in',
  'change-password': 'Change password',
  'email-settings': 'Your e-mails',
  'personal-tokens': 'Personal access tokens',
  'forgot-password': 'Forgot password',
  'set-password': 'Choose a password',
  admin: 'Admin Console',
  dashboard: 'Executive Security Posture',
  sla: 'SLA Analytics',
  findings: 'Findings Triage Inbox',
  'war-room': 'Zero-Day War Room',
  watchlist: 'Product Watchlist',
  'ai-reviews': 'AI Review Triage',
  sprawl: 'Dependency Sprawl',
  campaigns: 'Upgrade Campaigns',
  reports: 'Reports & Compliance Center',
  projects: 'Projects',
  'project-detail': 'Project Workspace',
  packages: 'Global Package Search',
  licenses: 'License Policies',
  'sla-settings': 'SLA Policies',
  suppressions: 'Suppressions',
  audit: 'Audit Logs',
  compliance: 'Compliance',
  notifications: 'Notifications',
  about: 'About',
  'not-found': 'Page not found',
}

/** Pages whose content depends on how recent the vulnerability data is. */
const FINDING_PAGES = new Set<AppRoute['page']>([
  'dashboard',
  'sla',
  'findings',
  'war-room',
  'reports',
  'campaigns',
  'projects',
  'project-detail',
  'packages',
  'compliance',
])

export function AppShell({ children }: { children: ReactNode }) {
  const { route, navigate } = useRouter()
  const auth = useAuth()
  const preferences = useRegionalDefaults(auth.user, auth.config?.locale)
  const [adminExpanded, setAdminExpanded] = useState(route.page === 'admin')

  useEffect(() => {
    if (route.page === 'admin') {
      setAdminExpanded(true)
    }
  }, [route.page])

  const isVisible = (item: NavItem) =>
    moduleVisible(auth.config, item.to) &&
    (!item.aiTriageOnly || auth.canTriageAiReviews) &&
    (!item.area || (item.area === 'appsec' ? auth.canDecideAppSec : auth.isAnyAuditor)) &&
    (!item.adminOnly || auth.isAdmin) &&
    (!item.localAuthOnly || auth.config?.localLoginEnabled === true)

  const pageTitle =
    route.page === 'admin'
      ? `Admin Console · ${ADMIN_SECTIONS.find((s) => s.id === route.section)?.label ?? 'Access & Identity'}`
      : PAGE_TITLES[route.page]

  // Browser tabs and history entries tell pages apart, and projects apart from each other.
  const project = useProject(route.page === 'project-detail' ? route.projectId : '')
  const documentTitle = route.page === 'project-detail' ? (project.data?.name ?? pageTitle) : pageTitle
  useEffect(() => {
    document.title = `${documentTitle} · Tromba`
  }, [documentTitle])

  const healthQuery = useQuery({
    queryKey: ['health'],
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/health')
      if (error || !data) {
        throw new Error('Unavailable')
      }
      return data
    },
    refetchInterval: 60_000,
  })

  const renderNavSection = (title: string, items: NavItem[]) => {
    const visibleItems = items.filter(isVisible)
    if (visibleItems.length === 0) return null
    return (
      <div className="space-y-1">
        <p className="px-3 text-xs font-semibold uppercase tracking-wider text-muted-foreground">
          {title}
        </p>
        <nav className="space-y-0.5" aria-label={title}>
          {visibleItems.map((item) => {
            const Icon = item.icon
            const active = item.match(route)
            return (
              <Link
                key={item.to}
                to={item.to}
                aria-current={active ? 'page' : undefined}
                className={cn(
                  'flex items-center gap-2.5 rounded-md px-3 py-2 text-sm font-medium transition-colors',
                  active
                    ? 'bg-primary text-primary-foreground shadow-xs'
                    : 'text-muted-foreground hover:bg-accent hover:text-accent-foreground',
                )}
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
                {(item.area || item.adminOnly) && (
                  <span
                    className={cn(
                      'ml-auto rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase',
                      active
                        ? 'bg-primary-foreground/15 text-primary-foreground'
                        : 'bg-secondary text-secondary-foreground',
                    )}
                  >
                    {item.adminOnly ? 'Admin' : item.area === 'appsec' ? 'AppSec' : 'Auditor'}
                  </span>
                )}
              </Link>
            )
          })}
        </nav>
      </div>
    )
  }

  return (
    <div className="flex min-h-screen bg-muted/20">
      <a
        href="#main"
        onClick={(e) => {
          e.preventDefault()
          document.getElementById('main')?.focus()
        }}
        className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-50 focus:rounded-md focus:bg-primary focus:px-4 focus:py-2 focus:text-sm focus:font-medium focus:text-primary-foreground"
      >
        Skip to content
      </a>

      {/* Sidebar */}
      <aside className="sticky top-0 hidden h-dvh w-64 shrink-0 flex-col border-r bg-card md:flex">
        <div className="flex h-16 items-center justify-between gap-2 border-b px-5">
          <Link to="/dashboard" className="flex items-center gap-2 focus-visible:outline-none">
            <img src="/brand/tromba-logo.svg" alt="Tromba" className="h-8 w-auto" />
          </Link>
          <Badge variant="secondary" className="text-[10px] uppercase tracking-wider">
            Portal
          </Badge>
        </div>

        <div className="flex-1 space-y-6 overflow-y-auto px-3 py-5">
          {renderNavSection('Posture', POSTURE_NAV)}
          {renderNavSection('Inventory', INVENTORY_NAV)}
          {renderNavSection('Governance', GOVERNANCE_NAV)}
          {auth.isAdmin && (
            <div className="space-y-1">
              <p className="px-3 text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                Administration
              </p>
              <nav className="space-y-1" aria-label="Administration">
                <button
                  type="button"
                  aria-expanded={adminExpanded}
                  onClick={() => {
                    if (route.page === 'admin') {
                      setAdminExpanded((prev) => !prev)
                    } else {
                      setAdminExpanded(true)
                      navigate('/admin')
                    }
                  }}
                  className={cn(
                    'flex w-full items-center gap-2.5 rounded-md px-3 py-2 text-left text-sm font-medium transition-colors',
                    route.page === 'admin'
                      ? 'bg-accent text-accent-foreground'
                      : 'text-muted-foreground hover:bg-accent hover:text-accent-foreground',
                  )}
                >
                  <Settings className="h-4 w-4 shrink-0" />
                  <span>Admin Console</span>
                  <span className="ml-auto flex items-center gap-1.5">
                    <span className="rounded bg-secondary px-1.5 py-0.5 text-[10px] font-semibold uppercase text-secondary-foreground">
                      Admin
                    </span>
                    {adminExpanded ? (
                      <ChevronDown className="h-3.5 w-3.5 shrink-0" />
                    ) : (
                      <ChevronRight className="h-3.5 w-3.5 shrink-0" />
                    )}
                  </span>
                </button>

                {adminExpanded && (
                  <div className="ml-4 space-y-0.5 border-l pl-2.5" aria-label="Admin Console sections">
                    {ADMIN_SECTIONS.filter((sec) => moduleVisible(auth.config, sec.id)).map((sec) => {
                      const Icon = sec.icon
                      const active = route.page === 'admin' && route.section === sec.id
                      return (
                        <Link
                          key={sec.id}
                          to={sec.to}
                          aria-current={active ? 'page' : undefined}
                          className={cn(
                            'flex items-center gap-2 rounded-md px-2.5 py-1.5 text-xs font-medium transition-colors',
                            active
                              ? 'bg-primary text-primary-foreground shadow-xs'
                              : 'text-muted-foreground hover:bg-accent hover:text-accent-foreground',
                          )}
                        >
                          <Icon className="h-3.5 w-3.5 shrink-0" />
                          <span className="truncate">{sec.label}</span>
                        </Link>
                      )
                    })}
                  </div>
                )}
              </nav>
            </div>
          )}
        </div>

        <div className="space-y-2 border-t p-4 text-xs">
          <div className="flex items-center justify-between gap-2">
            <span className="flex items-center gap-1.5 text-muted-foreground">
              <Radar className="h-3.5 w-3.5" />
              Vulnerability data
            </span>
            <VulnerabilityDataBadge />
          </div>
          <div className="flex items-center justify-between gap-2">
            <span className="flex items-center gap-1.5 text-muted-foreground">
              <Activity className="h-3.5 w-3.5" />
              API Status
            </span>
            {healthQuery.isPending ? (
              <Badge variant="secondary">Checking</Badge>
            ) : healthQuery.isError ? (
              <Badge variant="destructive">Offline</Badge>
            ) : (
              <Badge className="border-emerald-200 bg-emerald-50 text-emerald-700" variant="outline">
                {healthQuery.data.status}
              </Badge>
            )}
          </div>
          <Link
            to="/about"
            className={cn(
              'flex items-center justify-between gap-2 rounded-md px-1.5 py-1 text-xs transition-colors',
              route.page === 'about'
                ? 'bg-accent font-medium text-accent-foreground'
                : 'text-muted-foreground hover:bg-accent/60 hover:text-foreground',
            )}
          >
            <span className="flex items-center gap-1.5">
              <Info className="h-3.5 w-3.5" />
              About
            </span>
            {import.meta.env.VITE_APP_VERSION && (
              <span className="font-mono text-[11px] opacity-80">v{import.meta.env.VITE_APP_VERSION}</span>
            )}
          </Link>
        </div>
      </aside>

      {/* Main area */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 flex min-h-16 flex-wrap items-center justify-between gap-3 border-b bg-card/95 px-4 py-2 backdrop-blur-xs md:px-6">
          <div className="flex items-center gap-3">
            <Link to="/dashboard" className="flex items-center gap-2 md:hidden">
              <img src="/brand/tromba-icon.svg" alt="Tromba" className="h-6 w-6 rounded-sm" />
              <span className="text-sm font-bold">Tromba</span>
              <span className="text-muted-foreground">/</span>
            </Link>
            <h1 className="text-lg font-semibold tracking-tight">{pageTitle}</h1>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            {auth.devAuthEnabled && (
              <div className="flex items-center gap-2 rounded-md border bg-muted/40 px-2.5 py-1">
                <span className="text-xs font-medium text-muted-foreground">Dev Role</span>
                <Select
                  aria-label="Switch local development role"
                  value={auth.devRole}
                  onChange={(e) => auth.switchDevRole(e.target.value as DevRole)}
                  className="h-7 w-36 border-0 bg-background px-2 text-xs font-medium shadow-none"
                >
                  {USER_ROLES.map((r) => (
                    <option key={r} value={r}>
                      {ROLE_LABELS[r]}
                    </option>
                  ))}
                </Select>
              </div>
            )}

            <TourButton pageTitle={pageTitle} />
            <NotificationBell />

            <div className="flex items-center gap-2 text-sm">
              <UserCheck className="h-4 w-4 text-muted-foreground" />
              {auth.isLoading ? (
                <span className="text-xs text-muted-foreground">Signing in…</span>
              ) : auth.isError ? (
                <Badge variant="destructive">Auth Error</Badge>
              ) : (
                <>
                  <span className="hidden max-w-[180px] truncate text-xs font-medium sm:inline">
                    {auth.user ?? 'Anonymous'}
                  </span>
                  {auth.roles.map((role) => (
                    <Badge key={role} variant="secondary">
                      {roleLabel(role)}
                    </Badge>
                  ))}
                  {auth.user && <RegionalPreferences key={auth.user} {...preferences} />}
                </>
              )}
            </div>

            {auth.canSignOut && (
              <div className="flex items-center gap-1">
                <Link
                  to="/change-password"
                  className="inline-flex h-8 items-center gap-1.5 rounded-md px-2 text-xs font-medium text-muted-foreground hover:bg-accent hover:text-accent-foreground"
                >
                  <KeyRound className="h-3.5 w-3.5" />
                  Password
                </Link>
                <Link
                  to="/email-settings"
                  className="inline-flex h-8 items-center gap-1.5 rounded-md px-2 text-xs font-medium text-muted-foreground hover:bg-accent hover:text-accent-foreground"
                >
                  <Mail className="h-3.5 w-3.5" />
                  E-mails
                </Link>
                <Link
                  to="/account/tokens"
                  className="inline-flex h-8 items-center gap-1.5 rounded-md px-2 text-xs font-medium text-muted-foreground hover:bg-accent hover:text-accent-foreground"
                >
                  <ShieldCheck className="h-3.5 w-3.5" />
                  Tokens
                </Link>
                <button
                  type="button"
                  className="inline-flex h-8 items-center gap-1.5 rounded-md px-2 text-xs font-medium text-muted-foreground hover:bg-accent hover:text-accent-foreground"
                  onClick={() => void auth.signOut().then(() => navigate('/login', { replace: true }))}
                >
                  <LogOut className="h-3.5 w-3.5" />
                  Sign out
                </button>
              </div>
            )}
          </div>
        </header>

        {/* Mobile navigation strip */}
        <nav className="flex gap-1 overflow-x-auto border-b bg-card px-3 py-2 md:hidden" aria-label="Mobile navigation">
          {[...POSTURE_NAV, ...INVENTORY_NAV, ...GOVERNANCE_NAV, ...ADMIN_NAV]
            .filter(isVisible)
            .map((item) => {
              const active = item.match(route)
              return (
                <Link
                  key={item.to}
                  to={item.to}
                  aria-current={active ? 'page' : undefined}
                  className={cn(
                    'whitespace-nowrap rounded-md px-3 py-1.5 text-xs font-medium',
                    active ? 'bg-primary text-primary-foreground' : 'text-muted-foreground hover:bg-accent',
                  )}
                >
                  {item.label}
                </Link>
              )
            })}
        </nav>

        <main id="main" tabIndex={-1} className="mx-auto w-full max-w-7xl flex-1 p-4 focus:outline-none md:p-6">
          {FINDING_PAGES.has(route.page) && <VulnerabilityDataBanner />}
          {children}
        </main>
      </div>
    </div>
  )
}
