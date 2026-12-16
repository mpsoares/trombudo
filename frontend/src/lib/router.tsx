import { createContext, useCallback, useContext, useEffect, useMemo, useState, type AnchorHTMLAttributes, type ReactNode } from 'react'

export type AppRoute =
  | { page: 'projects' }
  | { page: 'project-detail'; projectId: string }
  | { page: 'packages' }
  | { page: 'licenses' }
  | { page: 'suppressions' }
  | { page: 'audit' }
  | { page: 'integrations' }

export function parseRoute(pathname: string): AppRoute {
  const clean = pathname.replace(/\/+$/, '') || '/'
  if (clean === '/' || clean === '/projects') {
    return { page: 'projects' }
  }
  const projectMatch = /^\/projects\/([^/]+)$/.exec(clean)
  if (projectMatch?.[1]) {
    return { page: 'project-detail', projectId: decodeURIComponent(projectMatch[1]) }
  }
  if (clean === '/packages') {
    return { page: 'packages' }
  }
  if (clean === '/licenses') {
    return { page: 'licenses' }
  }
  if (clean === '/suppressions') {
    return { page: 'suppressions' }
  }
  if (clean === '/audit') {
    return { page: 'audit' }
  }
  if (clean === '/integrations') {
    return { page: 'integrations' }
  }
  return { page: 'projects' }
}

interface RouterContextValue {
  pathname: string
  route: AppRoute
  navigate: (to: string) => void
}

const RouterContext = createContext<RouterContextValue | null>(null)

export function RouterProvider({ children }: { children: ReactNode }) {
  const [pathname, setPathname] = useState<string>(() =>
    typeof window !== 'undefined' ? window.location.pathname : '/projects',
  )

  useEffect(() => {
    const onPopState = () => setPathname(window.location.pathname)
    window.addEventListener('popstate', onPopState)
    return () => window.removeEventListener('popstate', onPopState)
  }, [])

  const navigate = useCallback((to: string) => {
    if (typeof window === 'undefined') return
    if (window.location.pathname !== to) {
      window.history.pushState(null, '', to)
    }
    setPathname(to)
    window.scrollTo({ top: 0, behavior: 'instant' })
  }, [])

  const value = useMemo<RouterContextValue>(
    () => ({
      pathname,
      route: parseRoute(pathname),
      navigate,
    }),
    [pathname, navigate],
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
