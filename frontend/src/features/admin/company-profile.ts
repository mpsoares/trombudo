import { useQuery } from '@tanstack/react-query'
import { apiClient, extractErrorMessage } from '@/lib/api-client'

export const COMPANY_KEY = ['company-profile'] as const

/** Every field is null until an Admin enters the details. */
export function useCompanyProfile() {
  return useQuery({
    queryKey: COMPANY_KEY,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/company-profile')
      if (!data) throw new Error(extractErrorMessage(error, 'Failed to load the company details'))
      return data
    },
  })
}
