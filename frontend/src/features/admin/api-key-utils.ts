import type { components } from '@/api/schema'

export type ApiKeyListItem = components['schemas']['ApiKeyListItem']
export type ApiKeySecretResponse =
  | components['schemas']['CreateApiKeyResponse']
  | components['schemas']['RotateApiKeyResponse']

/** Active and expired keys can be rotated in place; revoked keys are terminal. */
export function canRotateApiKey(key: Pick<ApiKeyListItem, 'revokedAt'>): boolean {
  return key.revokedAt === null
}

export function canRevokeApiKey(key: Pick<ApiKeyListItem, 'isActive'>): boolean {
  return key.isActive
}

export function apiKeyStatusLabel(key: Pick<ApiKeyListItem, 'isActive' | 'revokedAt'>): 'Active' | 'Revoked' | 'Expired' {
  if (key.isActive) return 'Active'
  return key.revokedAt ? 'Revoked' : 'Expired'
}
