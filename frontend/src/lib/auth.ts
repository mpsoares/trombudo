export type DevRole = 'Dev' | 'Auditor' | 'Admin'

const DEV_ROLE_STORAGE_KEY = 'tromba.devRole'

export function isClientDevAuthEnabled(): boolean {
  return import.meta.env.DEV || import.meta.env.VITE_ENABLE_DEV_AUTH === 'true'
}

export function getDevRole(): DevRole {
  if (typeof window === 'undefined') {
    return 'Dev'
  }
  const stored = window.localStorage.getItem(DEV_ROLE_STORAGE_KEY)
  if (stored === 'Dev' || stored === 'Auditor' || stored === 'Admin') {
    return stored
  }
  const envDefault = import.meta.env.VITE_DEV_AUTH_ROLE
  if (envDefault === 'Dev' || envDefault === 'Auditor' || envDefault === 'Admin') {
    return envDefault
  }
  return 'Dev'
}

export function setDevRole(role: DevRole): void {
  if (typeof window !== 'undefined') {
    window.localStorage.setItem(DEV_ROLE_STORAGE_KEY, role)
  }
}

export function getAuthHeaders(): Record<string, string> {
  if (isClientDevAuthEnabled()) {
    return {
      'X-Dev-Role': getDevRole(),
    }
  }
  return {}
}
