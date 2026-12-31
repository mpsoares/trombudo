import { createContext, useCallback, useContext, useEffect, useMemo, useState, type AnchorHTMLAttributes, type ReactNode } from 'react'
import { parseRoute, type AppRoute } from '@/lib/routes'

export type { AdminSection, AppRoute } from '@/lib/routes'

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
