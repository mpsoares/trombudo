import type { components } from '@/api/schema'

type Connection = components['schemas']['GitHubConnectionTest']
type Repository = components['schemas']['GitHubRepositoryOption']

export type ConnectionState = 'unconfigured' | 'checking' | 'inaccessible' | 'suspended' | 'limited' | 'ready'

/** What the last check says. A saved connection is not a working one. */
export function connectionState(connected: boolean, check: { data?: Connection; isError: boolean }): ConnectionState {
  if (!connected) return 'unconfigured'
  if (check.isError) return 'inaccessible'
  if (!check.data) return 'checking'
  if (check.data.suspended) return 'suspended'
  return missingPermissions(check.data).length > 0 ? 'limited' : 'ready'
}

export function missingPermissions(check: Connection): string[] {
  return [
    !check.canReadMetadata && 'Metadata (read)',
    !check.canWriteIssues && 'Issues (write), needed for tickets',
    !check.canWritePullRequests && 'Pull requests (write), needed for pull request comments',
  ].filter((text) => typeof text === 'string')
}

/** A repository ID that a person typed. Null for an empty field, undefined when it is no ID. */
export function repositoryId(text: string): number | null | undefined {
  const value = text.trim()
  if (!value) return null
  const id = Number(value)
  return /^\d+$/.test(value) && Number.isSafeInteger(id) && id > 0 ? id : undefined
}

export function findRepository(repositories: Repository[] | undefined, id: string): Repository | undefined {
  return repositories?.find((repository) => String(repository.id) === id)
}

/**
 * Whether to ask for consent: for a public repository, for one that already has consent, so that it can be withdrawn,
 * and for a chosen one whose visibility nobody could tell.
 */
export function asksForConsent(id: string, repository: Repository | undefined, allowed: boolean): boolean {
  if (!id) return false
  return repository ? repository.visibility === 'public' : allowed
}
