import createClient from 'openapi-fetch'
import type { components, paths } from './schema'

export type Company = components['schemas']['Company']
export type CompaniesResponse = components['schemas']['CompaniesResponse']

export const api = createClient<paths>()
export type Operation = components['schemas']['Operation']
export type Backup = components['schemas']['Backup']
export type CreateCompanyResponse = components['schemas']['CreateCompanyResponse']

interface Problem {
  detail?: string | null
  errors?: Record<string, string[]>
}

export class RequestError extends Error {
  readonly fields: Record<string, string[]>

  constructor(message: string, fields: Record<string, string[]> = {}) {
    super(message)
    this.fields = fields
  }
}

/** The data of an answer, or an error in words that the owner can act on. */
export async function read<T>(request: Promise<{ data?: T; error?: unknown; response: Response }>): Promise<T> {
  const { data, error, response } = await request.catch(() => {
    throw new RequestError('The tool did not answer. Check that kubectl port-forward is still running.')
  })
  if (response.ok) return data as T
  const problem = (error ?? {}) as Problem
  if (problem.errors) throw new RequestError('Check the marked fields.', problem.errors)
  throw new RequestError(problem.detail || `The tool answered with an error (${response.status}). Its log says more.`)
}
