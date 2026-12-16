import createClient, { type Middleware } from 'openapi-fetch'
import type { components, paths } from '@/api/schema'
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

type ProblemLike =
  | components['schemas']['ProblemDetails']
  | components['schemas']['HttpValidationProblemDetails']
  | undefined

export function extractErrorMessage(error: unknown, fallback = 'Request failed'): string {
  if (!error || typeof error !== 'object') {
    return error instanceof Error ? error.message : fallback
  }

  const problem = error as ProblemLike
  if (problem && 'errors' in problem && problem.errors) {
    const fieldMessages = Object.entries(problem.errors)
      .flatMap(([field, msgs]) => msgs.map((m) => (field ? `${field}: ${m}` : m)))
      .filter(Boolean)
    if (fieldMessages.length > 0) {
      return fieldMessages.join(' | ')
    }
  }

  if (problem?.detail) {
    return problem.detail
  }
  if (problem?.title) {
    return problem.title
  }
  return fallback
}
