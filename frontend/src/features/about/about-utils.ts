export interface AboutVersionInput {
  portalApi: string
  commitSha?: string | null
  dotnetRuntime: string
  postgresVersion?: string | null
}

export const DEFAULT_OPEN_SECTIONS = {
  about: true,
  versions: false,
  modules: false,
  license: false,
  notices: false,
} as const

export function resolveFrontendVersion(raw?: string | null): string {
  const trimmed = raw?.trim()
  return trimmed && trimmed.length > 0 ? trimmed : '0.0.0-dev'
}

export function formatVersionSummary(versions: AboutVersionInput, frontendVersion: string): string {
  const lines = [
    `Tromba Portal API: ${versions.portalApi}`,
    ...(versions.commitSha ? [`Commit: ${versions.commitSha}`] : []),
    `Frontend: ${resolveFrontendVersion(frontendVersion)}`,
    `.NET Runtime: ${versions.dotnetRuntime}`,
    `PostgreSQL: ${versions.postgresVersion ?? 'Unavailable'}`,
  ]
  return lines.join('\n')
}

export interface FilteredNoticesResult {
  text: string
  matchedLines: number
  totalLines: number
  isFiltered: boolean
}

export function filterNoticesText(rawText: string, query: string): FilteredNoticesResult {
  const lines = rawText.replace(/\r\n/g, '\n').split('\n')
  const trimmed = query.trim().toLowerCase()
  if (!trimmed) {
    return {
      text: rawText,
      matchedLines: lines.length,
      totalLines: lines.length,
      isFiltered: false,
    }
  }

  const matches = lines.filter((line) => line.toLowerCase().includes(trimmed))
  return {
    text: matches.join('\n'),
    matchedLines: matches.length,
    totalLines: lines.length,
    isFiltered: true,
  }
}
