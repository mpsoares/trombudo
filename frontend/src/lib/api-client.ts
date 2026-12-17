import createClient, { type Middleware } from 'openapi-fetch'
import type { components, paths } from '@/api/schema'
import { getAuthHeaders } from '@/lib/auth'

export const apiBaseUrl = import.meta.env.VITE_API_BASE_URL ?? 'http://localhost:5080'

const authMiddleware: Middleware = {
  onRequest({ request }) {
    const headers = getAuthHeaders()
    for (const [key, value] of Object.entries(headers)) {
      request.headers.set(key, value)
    }
    return request
  },
}

export const apiClient = createClient<paths>({ baseUrl: apiBaseUrl })
apiClient.use(authMiddleware)

export async function downloadAuthenticatedReport(
  relativeUrl: string,
  fallbackFilename: string,
): Promise<void> {
  const url = `${apiBaseUrl.replace(/\/+$/, '')}${relativeUrl}`
  const response = await fetch(url, { headers: getAuthHeaders() })
  if (!response.ok) {
    const text = await response.text()
    throw new Error(text || `Report download failed (HTTP ${response.status})`)
  }
  const blob = await response.blob()
  const cd = response.headers.get('content-disposition') ?? ''
  const match = /filename\*?=(?:UTF-8''|")?([^";\r\n"]+)/i.exec(cd)
  const filename = match?.[1] ? decodeURIComponent(match[1]) : fallbackFilename

  const objectUrl = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = objectUrl
  a.download = filename
  a.click()
  URL.revokeObjectURL(objectUrl)
}

export async function openAuthenticatedHtmlReport(relativeUrl: string): Promise<void> {
  const url = `${apiBaseUrl.replace(/\/+$/, '')}${relativeUrl}`
  const response = await fetch(url, { headers: getAuthHeaders() })
  if (!response.ok) {
    const text = await response.text()
    throw new Error(text || `Report preview failed (HTTP ${response.status})`)
  }
  const html = await response.text()
  const blob = new Blob([html], { type: 'text/html;charset=utf-8' })
  const objectUrl = URL.createObjectURL(blob)
  window.open(objectUrl, '_blank', 'noopener,noreferrer')
}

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
