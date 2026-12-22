import type { components } from '@/api/schema'
import { apiBaseUrl, extractErrorMessage, SESSION_EXPIRED_EVENT } from '@/lib/api-client'
import { getAuthHeaders } from '@/lib/auth'
import { createTraceParent } from '@/lib/trace'

export type SbomImportResponse = components['schemas']['SbomImportResponse']

export async function uploadProjectSbom(
  projectId: string,
  params: {
    file: File
    branch?: string
    commitSha?: string
  },
): Promise<SbomImportResponse> {
  const form = new FormData()
  form.append('file', params.file, params.file.name)
  if (params.branch?.trim()) {
    form.append('branch', params.branch.trim())
  }
  if (params.commitSha?.trim()) {
    form.append('commitSha', params.commitSha.trim())
  }

  const url = `${apiBaseUrl.replace(/\/+$/, '')}/api/v1/projects/${encodeURIComponent(projectId)}/sbom-imports`
  const response = await fetch(url, {
    method: 'POST',
    headers: {
      ...getAuthHeaders(),
      traceparent: createTraceParent(),
    },
    credentials: 'include',
    body: form,
  })

  if (response.status === 401) {
    window.dispatchEvent(new Event(SESSION_EXPIRED_EVENT))
  }

  if (!response.ok) {
    let message = `SBOM import failed (HTTP ${response.status})`
    try {
      const problem = (await response.json()) as unknown
      message = extractErrorMessage(problem, message)
    } catch {
      const text = await response.text().catch(() => '')
      if (text) message = text
    }
    throw new Error(message)
  }

  return (await response.json()) as SbomImportResponse
}
