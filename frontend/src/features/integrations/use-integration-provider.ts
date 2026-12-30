import { useQuery } from '@tanstack/react-query'
import { apiClient, extractErrorMessage } from '@/lib/api-client'

export function useIntegrationProvider() {
  return useQuery({
    queryKey: ['integrations', 'provider'],
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/integrations/provider')
      if (error || !data) throw new Error(extractErrorMessage(error, 'Failed to load the selected provider'))
      return data
    },
  })
}

export function useGitHubSettings() {
  return useQuery({
    queryKey: ['integrations', 'github'],
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/integrations/github')
      if (error || !data) throw new Error(extractErrorMessage(error, 'Failed to load the GitHub settings'))
      return data
    },
  })
}

/** Asks GitHub what the app may do. It only reads, so it can run whenever the page opens. */
export function useGitHubConnection(connected: boolean) {
  return useQuery({
    queryKey: ['integrations', 'github', 'connection'],
    enabled: connected,
    retry: false,
    staleTime: 5 * 60 * 1000,
    refetchOnWindowFocus: false,
    queryFn: async () => {
      const { data, error } = await apiClient.POST('/api/v1/integrations/github/test')
      if (error || !data) throw new Error(extractErrorMessage(error, 'GitHub could not be reached'))
      return data
    },
  })
}
