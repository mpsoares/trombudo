/** The names of the providers as people know them. */
const PROVIDER_NAMES: Record<string, string> = { AzureDevOps: 'Azure DevOps', GitHub: 'GitHub', None: 'No provider' }

export function providerName(provider: string | null | undefined): string {
  return PROVIDER_NAMES[provider ?? 'None'] ?? 'No provider'
}

export function isSafeHttpsUrl(raw: string | null | undefined): raw is string {
  if (!raw) return false
  try {
    const url = new URL(raw)
    return url.protocol === 'https:' && !url.username && !url.password
  } catch {
    return false
  }
}

const GITHUB_ISSUE = /^https:\/\/github\.com\/([\w.-]+\/[\w.-]+)\/issues\/(\d+)$/

export interface WorkItemReference {
  id: string
  provider?: string | null
  url?: string | null
  /** The Azure DevOps address for a number whose own address was never saved. */
  azureBase?: string | null
}

/**
 * How a ticket is shown: owner/repo#123 for GitHub, because a number alone is ambiguous there, and #123 for Azure DevOps.
 * A ticket whose address is unknown has no link. The address of the current provider is never used for a ticket of another one.
 */
export function workItemLink({ id, provider, url, azureBase }: WorkItemReference): { label: string; href: string | null; provider: string } {
  const issue = url ? GITHUB_ISSUE.exec(url) : null
  if (issue) return { label: `${issue[1]}#${issue[2]}`, href: url!, provider: 'GitHub' }
  const name = providerName(provider ?? 'AzureDevOps')
  if (provider === 'GitHub') return { label: `#${id}`, href: null, provider: name }
  if (isSafeHttpsUrl(url)) return { label: `#${id}`, href: url, provider: name }
  return { label: `#${id}`, href: isSafeHttpsUrl(azureBase) ? azureBase + encodeURIComponent(id) : null, provider: name }
}
