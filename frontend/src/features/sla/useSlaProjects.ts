import { useQuery } from '@tanstack/react-query'
import type { components } from '@/api/schema'
import { apiClient, extractErrorMessage } from '@/lib/api-client'

export function useSlaProjects(enabled = true) {
  return useQuery({
    queryKey: ['sla-projects'], enabled,
    queryFn: async () => {
      const result: components['schemas']['ProjectListItem'][] = []
      for (let page = 1; ; page++) {
        const { data, error } = await apiClient.GET('/api/v1/projects', { params: { query: { page, pageSize: 200 } } })
        if (!data) throw new Error(extractErrorMessage(error, 'Cannot load projects'))
        result.push(...data.items)
        if (!data.items.length || result.length >= Number(data.totalCount)) return result
      }
    },
  })
}
