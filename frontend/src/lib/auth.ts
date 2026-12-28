import { parseRole, type UserRole } from '@/lib/roles'

export type DevRole = UserRole

const DEV_ROLE_STORAGE_KEY = 'tromba.devRole'

export function isClientDevAuthEnabled(): boolean {
  return import.meta.env.DEV || import.meta.env.VITE_ENABLE_DEV_AUTH === 'true'
}

export function getDevRole(): DevRole {
  if (typeof window === 'undefined') {
    return 'Dev'
  }
  return parseRole(window.localStorage.getItem(DEV_ROLE_STORAGE_KEY)) ?? parseRole(import.meta.env.VITE_DEV_AUTH_ROLE) ?? 'Dev'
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
