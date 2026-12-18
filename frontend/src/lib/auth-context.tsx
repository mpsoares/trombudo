import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import type { components } from '@/api/schema'
import { apiClient, extractErrorMessage, SESSION_EXPIRED_EVENT } from '@/lib/api-client'
import { getDevRole, isClientDevAuthEnabled, setDevRole as persistDevRole, type DevRole } from '@/lib/auth'

export type AuthConfig = components['schemas']['AuthConfigResponse']
export type CurrentUser = components['schemas']['CurrentUserResponse']

/** `authScheme` of a user signed in with a local account (cookie session). */
const SESSION_SCHEME = 'TrombaSession'

export type AuthStatus = 'loading' | 'authenticated' | 'unauthenticated' | 'error'

interface AuthContextValue {
  user: string | null
  email: string | null
  displayName: string | null
  roles: string[]
  authScheme: string | null
  devRole: DevRole
  devAuthEnabled: boolean
  /** The server's sign-in setup (`GET /api/v1/auth/config`). Null until loaded or if it could not be loaded. */
  config: AuthConfig | null
  configError: string | null
  status: AuthStatus
  isLoading: boolean
  isError: boolean
  errorMessage: string | null
  mustChangePassword: boolean
  /** True for a cookie session, i.e. there is something to sign out of. */
  canSignOut: boolean
  isAuditor: boolean
  isAdmin: boolean
  hasRole: (role: DevRole) => boolean
  switchDevRole: (role: DevRole) => void
  /** Store the user returned by a successful login so the app can render without another round trip. */
  setSession: (user: CurrentUser) => void
  /** Re-read the current user, e.g. after the password was changed. */
  refreshSession: () => Promise<void>
  signOut: () => Promise<void>
}

const AuthContext = createContext<AuthContextValue | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient()
  const [devRole, setDevRoleState] = useState<DevRole>(() => getDevRole())
  const meKey = useMemo(() => ['auth', 'me', devRole] as const, [devRole])

  const configQuery = useQuery({
    queryKey: ['auth', 'config'],
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/auth/config')
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load sign-in settings'))
      }
      return data
    },
    retry: 1,
    staleTime: 5 * 60_000,
  })

  const meQuery = useQuery({
    queryKey: meKey,
    queryFn: async (): Promise<CurrentUser | null> => {
      const { data, error, response } = await apiClient.GET('/api/v1/auth/me')
      // Not signed in is a normal state (show the login page), not a failure.
      if (response.status === 401) {
        return null
      }
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load current user session'))
      }
      return data
    },
    retry: false,
  })

  // A 401 from any other call means the session ended (expired, user disabled, password reset). Look again.
  useEffect(() => {
    const onExpired = () => {
      void queryClient.invalidateQueries({ queryKey: ['auth', 'me'] })
    }
    window.addEventListener(SESSION_EXPIRED_EVENT, onExpired)
    return () => window.removeEventListener(SESSION_EXPIRED_EVENT, onExpired)
  }, [queryClient])

  const switchDevRole = useCallback(
    (role: DevRole) => {
      persistDevRole(role)
      setDevRoleState(role)
      void queryClient.invalidateQueries()
    },
    [queryClient],
  )

  const setSession = useCallback(
    (user: CurrentUser) => {
      queryClient.setQueryData(meKey, user)
    },
    [queryClient, meKey],
  )

  const refreshSession = useCallback(async () => {
    await queryClient.invalidateQueries({ queryKey: ['auth', 'me'] })
  }, [queryClient])

  const signOut = useCallback(async () => {
    await apiClient.POST('/api/v1/auth/logout')
    queryClient.removeQueries({ predicate: (query) => query.queryKey[0] !== 'auth' })
    queryClient.setQueryData(meKey, null)
  }, [queryClient, meKey])

  const value = useMemo<AuthContextValue>(() => {
    const me = meQuery.data ?? null
    const roles = me?.roles ?? (meQuery.isPending && isClientDevAuthEnabled() ? [devRole] : [])
    const hasRole = (role: DevRole) => roles.some((r) => r.toLowerCase() === role.toLowerCase())
    const isAdmin = hasRole('Admin')
    const isAuditor = isAdmin || hasRole('Auditor')
    const devAuthEnabled = me?.devAuthEnabled ?? configQuery.data?.devAuthEnabled ?? false

    const status: AuthStatus = meQuery.isPending
      ? 'loading'
      : meQuery.isError
        ? 'error'
        : me
          ? 'authenticated'
          : 'unauthenticated'

    return {
      user: me?.user ?? null,
      email: me?.email ?? null,
      displayName: me?.displayName ?? null,
      roles,
      authScheme: me?.authScheme ?? null,
      devRole,
      devAuthEnabled,
      config: configQuery.data ?? null,
      configError: configQuery.error instanceof Error ? configQuery.error.message : null,
      status,
      isLoading: meQuery.isPending,
      isError: meQuery.isError,
      errorMessage: meQuery.error instanceof Error ? meQuery.error.message : null,
      mustChangePassword: me?.mustChangePassword ?? false,
      canSignOut: me?.authScheme === SESSION_SCHEME,
      isAuditor,
      isAdmin,
      hasRole,
      switchDevRole,
      setSession,
      refreshSession,
      signOut,
    }
  }, [
    configQuery.data,
    configQuery.error,
    devRole,
    meQuery.data,
    meQuery.error,
    meQuery.isError,
    meQuery.isPending,
    refreshSession,
    setSession,
    signOut,
    switchDevRole,
  ])

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext)
  if (!ctx) {
    throw new Error('useAuth must be used inside AuthProvider')
  }
  return ctx
}
