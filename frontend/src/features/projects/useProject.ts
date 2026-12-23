import { useQuery } from '@tanstack/react-query'
import { apiClient, extractErrorMessage } from '@/lib/api-client'

export function useProject(projectId: string) {
  return useQuery({
    queryKey: ['projects', projectId],
    enabled: projectId.length > 0,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/projects/{id}', {
        params: { path: { id: projectId } },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load project detail'))
      }
      return data
    },
  })
}
