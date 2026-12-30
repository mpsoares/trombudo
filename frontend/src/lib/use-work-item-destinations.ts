import { useQuery } from '@tanstack/react-query'
import { apiClient, extractErrorMessage } from './api-client'

/** Which provider receives new tickets, where they go for each project, and the addresses of older Azure DevOps tickets. */
export function useWorkItemDestinations() {
  return useQuery({
    queryKey: ['work-items', 'link-bases'],
    staleTime: 5 * 60 * 1000,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/work-items/link-bases')
      if (error || !data) throw new Error(extractErrorMessage(error, 'Failed to load the ticket destinations'))
      return data
    },
  })
}

/** Where a new ticket goes: for a project, or without one for an advisory of the company watchlist. Null while unknown. */
export function useTicketDestination(projectId?: string) {
  const { data } = useWorkItemDestinations()
  if (!data) return null
  const target = projectId ? data.projectDestinations?.[projectId] ?? data.defaultDestination : data.advisoryDestination
  return { provider: data.provider ?? 'None', name: target?.name ?? null, blocked: target?.blockedReason ?? null }
}
