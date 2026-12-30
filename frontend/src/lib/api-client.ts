import createClient, { type Middleware } from 'openapi-fetch'
import type { components, paths } from '@/api/schema'
import { getAuthHeaders } from '@/lib/auth'
import { createTraceParent } from '@/lib/trace'

export const apiBaseUrl = import.meta.env.VITE_API_BASE_URL ?? 'http://localhost:5080'

/** Fired when an API call comes back 401 outside `/api/v1/auth/*`, i.e. the session ended while the SPA was open. */
export const SESSION_EXPIRED_EVENT = 'tromba:session-expired'

const authMiddleware: Middleware = {
  onRequest({ request }) {
    const headers = getAuthHeaders()
    for (const [key, value] of Object.entries(headers)) {
      request.headers.set(key, value)
    }
    if (!request.headers.has('traceparent')) {
      request.headers.set('traceparent', createTraceParent())
    }
    return request
  },
}

const sessionMiddleware: Middleware = {
  onResponse({ request, response }) {
    if (response.status === 401 && !new URL(request.url, window.location.origin).pathname.startsWith('/api/v1/auth/')) {
      window.dispatchEvent(new Event(SESSION_EXPIRED_EVENT))
    }
    return response
  },
}

// `credentials: 'include'` sends the session cookie when the SPA and API are on different origins (Vite dev server).
export const apiClient = createClient<paths>({ baseUrl: apiBaseUrl, credentials: 'include' })
apiClient.use(authMiddleware)
apiClient.use(sessionMiddleware)

export function saveBlob(blob: Blob, filename: string): void {
  const objectUrl = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = objectUrl
  a.download = filename
  a.click()
  URL.revokeObjectURL(objectUrl)
}

export async function downloadAuthenticatedReport(
  relativeUrl: string,
  fallbackFilename: string,
): Promise<void> {
  const url = `${apiBaseUrl.replace(/\/+$/, '')}${relativeUrl}`
  const response = await fetch(url, {
    headers: { ...getAuthHeaders(), traceparent: createTraceParent() },
    credentials: 'include',
  })
  if (!response.ok) {
    const text = await response.text()
    throw new Error(text || `Report download failed (HTTP ${response.status})`)
  }
  const blob = await response.blob()
  const cd = response.headers.get('content-disposition') ?? ''
  const match = /filename\*?=(?:UTF-8''|")?([^";\r\n"]+)/i.exec(cd)
  const filename = match?.[1] ? decodeURIComponent(match[1]) : fallbackFilename

  saveBlob(blob, filename)
}

export async function downloadAuthenticatedPostReport(
  relativeUrl: string,
  body: unknown,
  fallbackFilename: string,
): Promise<void> {
  const url = `${apiBaseUrl.replace(/\/+$/, '')}${relativeUrl}`
  const response = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...getAuthHeaders(), traceparent: createTraceParent() },
    credentials: 'include',
    body: JSON.stringify(body),
  })
  if (!response.ok) {
    let message = `Report export failed (HTTP ${response.status})`
    try {
      const json = (await response.json()) as ProblemLike
      message = extractErrorMessage(json, message)
    } catch {
      const text = await response.text().catch(() => '')
      if (text) message = text
    }
    throw new Error(message)
  }
  const blob = await response.blob()
  const cd = response.headers.get('content-disposition') ?? ''
  const match = /filename\*?=(?:UTF-8''|")?([^";\r\n"]+)/i.exec(cd)
  const filename = match?.[1] ? decodeURIComponent(match[1]) : fallbackFilename

  saveBlob(blob, filename)
}

export async function openAuthenticatedHtmlReport(relativeUrl: string): Promise<void> {
  const url = `${apiBaseUrl.replace(/\/+$/, '')}${relativeUrl}`
  const response = await fetch(url, {
    headers: { ...getAuthHeaders(), traceparent: createTraceParent() },
    credentials: 'include',
  })
  if (!response.ok) {
    const text = await response.text()
    throw new Error(text || `Report preview failed (HTTP ${response.status})`)
  }
  const html = await response.text()
  const blob = new Blob([html], { type: 'text/html;charset=utf-8' })
  const objectUrl = URL.createObjectURL(blob)
  window.open(objectUrl, '_blank', 'noopener,noreferrer')
}

export async function openAuthenticatedPostHtmlReport(
  relativeUrl: string,
  body: unknown,
): Promise<void> {
  const url = `${apiBaseUrl.replace(/\/+$/, '')}${relativeUrl}`
  const response = await fetch(url, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...getAuthHeaders(),
      traceparent: createTraceParent(),
    },
    credentials: 'include',
    body: JSON.stringify(body),
  })
  if (!response.ok) {
    let message = `Report preview failed (HTTP ${response.status})`
    try {
      const json = (await response.json()) as ProblemLike
      message = extractErrorMessage(json, message)
    } catch {
      const text = await response.text().catch(() => '')
      if (text) message = text
    }
    throw new Error(message)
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
