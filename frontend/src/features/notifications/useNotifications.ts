import { useSyncExternalStore } from 'react'
import { useQuery } from '@tanstack/react-query'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'

export function useNotifications() {
  const { roles } = useAuth()
  return useQuery({
    // Reviewers get suppression requests that others do not.
    queryKey: ['notifications', roles],
    refetchInterval: 5 * 60_000,
    refetchOnWindowFocus: true,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/notifications')
      if (error || !data) throw new Error(extractErrorMessage(error, 'Failed to load notifications'))
      return data
    },
  })
}

const listeners = new Set<() => void>()

function subscribe(listener: () => void) {
  listeners.add(listener)
  window.addEventListener('storage', listener)
  return () => {
    listeners.delete(listener)
    window.removeEventListener('storage', listener)
  }
}

/** When the newest notification this user has read happened. Kept per browser. */
export function useReadUntil(): [string | null, (occurredAt: string) => void] {
  const key = `tromba-notifications-read:${useAuth().user ?? ''}`
  const value = useSyncExternalStore(subscribe, () => localStorage.getItem(key))
  return [
    value,
    (occurredAt) => {
      localStorage.setItem(key, occurredAt)
      listeners.forEach((listener) => listener())
    },
  ]
}

export function isUnread(occurredAt: string, readUntil: string | null): boolean {
  return readUntil === null || Date.parse(occurredAt) > Date.parse(readUntil)
}
