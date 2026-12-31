export type AdminSection = 'company' | 'access' | 'projects' | 'feeds' | 'operations' | 'integrations' | 'ai-review'

export type AppRoute =
  | { page: 'login' }
  | { page: 'change-password' }
  | { page: 'email-settings' }
  | { page: 'personal-tokens' }
  | { page: 'forgot-password' }
  | { page: 'set-password' }
  | { page: 'admin'; section: AdminSection }
  | { page: 'dashboard' }
  | { page: 'sla' }
  | { page: 'findings' }
  | { page: 'war-room' }
  | { page: 'watchlist' }
  | { page: 'ai-reviews' }
  | { page: 'sprawl' }
  | { page: 'campaigns' }
  | { page: 'reports' }
  | { page: 'projects' }
  | { page: 'project-detail'; projectId: string; reviewId?: string }
  | { page: 'packages' }
  | { page: 'licenses' }
  | { page: 'sla-settings' }
  | { page: 'suppressions' }
  | { page: 'audit' }
  | { page: 'compliance' }
  | { page: 'notifications' }
  | { page: 'about' }
  | { page: 'not-found' }

export function parseRoute(pathname: string): AppRoute {
  const clean = pathname.replace(/\/+$/, '') || '/'
  if (clean === '/login') return { page: 'login' }
  if (clean === '/change-password') return { page: 'change-password' }
  if (clean === '/email-settings') return { page: 'email-settings' }
  if (clean === '/account/tokens') return { page: 'personal-tokens' }
  if (clean === '/forgot-password') return { page: 'forgot-password' }
  if (clean === '/set-password') return { page: 'set-password' }
  if (clean === '/admin' || clean === '/admin/access' || clean === '/admin/users') {
    return { page: 'admin', section: 'access' }
  }
  if (clean === '/admin/company') return { page: 'admin', section: 'company' }
  if (clean === '/admin/projects') return { page: 'admin', section: 'projects' }
  if (clean === '/admin/feeds') return { page: 'admin', section: 'feeds' }
  if (clean === '/admin/operations') return { page: 'admin', section: 'operations' }
  if (clean === '/admin/ai-review') return { page: 'admin', section: 'ai-review' }
  if (clean === '/admin/integrations' || clean === '/integrations') {
    return { page: 'admin', section: 'integrations' }
  }
  if (clean === '/' || clean === '/dashboard') {
    return { page: 'dashboard' }
  }
  if (clean === '/sla') return { page: 'sla' }
  if (clean === '/findings') {
    return { page: 'findings' }
  }
  if (clean === '/war-room') return { page: 'war-room' }
  if (clean === '/watchlist') return { page: 'watchlist' }
  if (clean === '/ai-reviews') return { page: 'ai-reviews' }
  if (clean === '/sprawl') return { page: 'sprawl' }
  if (clean === '/campaigns') return { page: 'campaigns' }
  if (clean === '/reports') {
    return { page: 'reports' }
  }
  if (clean === '/projects') {
    return { page: 'projects' }
  }
  const projectMatch = /^\/projects\/([^/]+)(?:\/ai-reviews\/([^/]+))?$/.exec(clean)
  if (projectMatch?.[1]) {
    try {
      return { page: 'project-detail', projectId: decodeURIComponent(projectMatch[1]), reviewId: projectMatch[2] }
    } catch {
      return { page: 'not-found' }
    }
  }
  if (clean === '/packages') {
    return { page: 'packages' }
  }
  if (clean === '/licenses') {
    return { page: 'licenses' }
  }
  if (clean === '/settings/sla') return { page: 'sla-settings' }
  if (clean === '/suppressions') {
    return { page: 'suppressions' }
  }
  if (clean === '/audit') {
    return { page: 'audit' }
  }
  if (clean === '/compliance') return { page: 'compliance' }
  if (clean === '/notifications') return { page: 'notifications' }
  if (clean === '/about') return { page: 'about' }
  return { page: 'not-found' }
}
