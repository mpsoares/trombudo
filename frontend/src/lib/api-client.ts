import createClient, { type Middleware } from 'openapi-fetch'
import type { paths } from '@/api/schema'
import { getAuthHeaders } from '@/lib/auth'

const baseUrl = import.meta.env.VITE_API_BASE_URL ?? 'http://localhost:5080'

const authMiddleware: Middleware = {
  onRequest({ request }) {
    const headers = getAuthHeaders()
    for (const [key, value] of Object.entries(headers)) {
      request.headers.set(key, value)
    }
    return request
  },
}

export const apiClient = createClient<paths>({ baseUrl })
apiClient.use(authMiddleware)
