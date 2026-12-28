import { createContext, useCallback, useContext, useEffect, useMemo, useState, type AnchorHTMLAttributes, type ReactNode } from 'react'

export type AdminSection = 'company' | 'access' | 'projects' | 'feeds' | 'operations' | 'integrations' | 'ai-review'

export type AppRoute =
  | { page: 'login' }
  | { page: 'change-password' }
  | { page: 'email-settings' }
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
  | { page: 'not-found' }

export function parseRoute(pathname: string): AppRoute {
  const clean = pathname.replace(/\/+$/, '') || '/'
  if (clean === '/login') return { page: 'login' }
  if (clean === '/change-password') return { page: 'change-password' }
  if (clean === '/email-settings') return { page: 'email-settings' }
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
    return { page: 'project-detail', projectId: decodeURIComponent(projectMatch[1]), reviewId: projectMatch[2] }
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
  return { page: 'not-found' }
}

interface RouterContextValue {
  pathname: string
  search: string
  route: AppRoute
  /** `scroll: false` keeps the scroll position, for changes that update the current page. */
  navigate: (to: string, options?: { replace?: boolean; scroll?: boolean }) => void
}

const RouterContext = createContext<RouterContextValue | null>(null)

export function RouterProvider({ children }: { children: ReactNode }) {
  const [locationState, setLocationState] = useState<{ pathname: string; search: string }>(() =>
    typeof window !== 'undefined'
      ? { pathname: window.location.pathname, search: window.location.search }
      : { pathname: '/dashboard', search: '' },
  )

  useEffect(() => {
    const onPopState = () =>
      setLocationState({ pathname: window.location.pathname, search: window.location.search })
    window.addEventListener('popstate', onPopState)
    return () => window.removeEventListener('popstate', onPopState)
  }, [])

  const navigate = useCallback((to: string, options?: { replace?: boolean; scroll?: boolean }) => {
    if (typeof window === 'undefined') return
    const url = new URL(to, window.location.origin)
    const nextUrl = `${url.pathname}${url.search}`
    const currentUrl = `${window.location.pathname}${window.location.search}`
    if (currentUrl !== nextUrl) {
      if (options?.replace) {
        window.history.replaceState(null, '', nextUrl)
      } else {
        window.history.pushState(null, '', nextUrl)
      }
    }
    setLocationState({ pathname: url.pathname, search: url.search })
    if (options?.scroll !== false) window.scrollTo({ top: 0, behavior: 'instant' })
  }, [])

  const value = useMemo<RouterContextValue>(
    () => ({
      pathname: locationState.pathname,
      search: locationState.search,
      route: parseRoute(locationState.pathname),
      navigate,
    }),
    [locationState, navigate],
  )

  return <RouterContext.Provider value={value}>{children}</RouterContext.Provider>
}

export function useRouter(): RouterContextValue {
  const ctx = useContext(RouterContext)
  if (!ctx) {
    throw new Error('useRouter must be used inside RouterProvider')
  }
  return ctx
}

/**
 * One query parameter as state, for something open on the page that can be linked. Setting it adds a history entry, so Back
 * closes it. Clearing it does not.
 */
export function useUrlParam(name: string): [string | null, (value: string | null) => void] {
  const { pathname, search, navigate } = useRouter()
  return [
    new URLSearchParams(search).get(name),
    (value) => {
      const params = new URLSearchParams(search)
      if (value === null) params.delete(name)
      else params.set(name, value)
      const query = params.toString()
      navigate(query ? `${pathname}?${query}` : pathname, { replace: value === null, scroll: false })
    },
  ]
}

interface LinkProps extends Omit<AnchorHTMLAttributes<HTMLAnchorElement>, 'href'> {
  to: string
}

export function Link({ to, onClick, ...props }: LinkProps) {
  const { navigate } = useRouter()
  return (
    <a
      href={to}
      onClick={(e) => {
        onClick?.(e)
        if (e.defaultPrevented || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) {
          return
        }
        e.preventDefault()
        navigate(to)
      }}
      {...props}
    />
  )
}
