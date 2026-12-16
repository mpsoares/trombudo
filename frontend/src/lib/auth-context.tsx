import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { getDevRole, isClientDevAuthEnabled, setDevRole as persistDevRole, type DevRole } from '@/lib/auth'

interface AuthContextValue {
  user: string | null
  roles: string[]
  authScheme: string | null
  devRole: DevRole
  devAuthEnabled: boolean
  isLoading: boolean
  isError: boolean
  errorMessage: string | null
  isAuditor: boolean
  isAdmin: boolean
  hasRole: (role: DevRole) => boolean
  switchDevRole: (role: DevRole) => void
}

const AuthContext = createContext<AuthContextValue | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient()
  const [devRole, setDevRoleState] = useState<DevRole>(() => getDevRole())

  const meQuery = useQuery({
    queryKey: ['auth', 'me', devRole],
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/auth/me')
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load current user session'))
      }
      return data
    },
  })

  const switchDevRole = useCallback(
    (role: DevRole) => {
      persistDevRole(role)
      setDevRoleState(role)
      void queryClient.invalidateQueries()
    },
    [queryClient],
  )

  const value = useMemo<AuthContextValue>(() => {
    const roles = meQuery.data?.roles ?? (isClientDevAuthEnabled() ? [devRole] : [])
    const hasRole = (role: DevRole) => roles.some((r) => r.toLowerCase() === role.toLowerCase())
    const isAdmin = hasRole('Admin')
    const isAuditor = isAdmin || hasRole('Auditor')
    const devAuthEnabled = meQuery.data?.devAuthEnabled ?? isClientDevAuthEnabled()

    return {
      user: meQuery.data?.user ?? null,
      roles,
      authScheme: meQuery.data?.authScheme ?? null,
      devRole,
      devAuthEnabled,
      isLoading: meQuery.isPending,
      isError: meQuery.isError,
      errorMessage: meQuery.error instanceof Error ? meQuery.error.message : null,
      isAuditor,
      isAdmin,
      hasRole,
      switchDevRole,
    }
  }, [devRole, meQuery.data, meQuery.error, meQuery.isError, meQuery.isPending, switchDevRole])

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext)
  if (!ctx) {
    throw new Error('useAuth must be used inside AuthProvider')
  }
  return ctx
}
