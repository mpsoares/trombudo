import type { components } from '@/api/schema'

export type AssessmentHealth = components['schemas']['AssessmentHealth']
export type IncompleteAssessmentItem = components['schemas']['IncompleteAssessmentItem']
export type StaleProjectItem = components['schemas']['StaleProjectItem']
export type DependencyScopeCounts = components['schemas']['DependencyScopeCounts']

export interface ScanGapItem {
  projectId: string
  projectName: string
  projectSlug: string
  ownerTeam: string | null
  incomplete: IncompleteAssessmentItem | null
  stale: StaleProjectItem | null
}

function num(value: number | string | null | undefined): number {
  if (value === null || value === undefined || value === '') return 0
  const parsed = typeof value === 'number' ? value : Number(value)
  return Number.isFinite(parsed) ? parsed : 0
}

/**
 * Only surface the dashboard incomplete-scan warning when at least one project actually
 * reported a partial, failed, or filtered/split assessment. `notReported` stays quiet.
 */
export function shouldShowIncompleteBanner(health?: AssessmentHealth | null): boolean {
  if (!health) return false
  return num(health.incompleteProjects) > 0
}

export function buildIncompleteMap(health?: AssessmentHealth | null): Map<string, IncompleteAssessmentItem> {
  const map = new Map<string, IncompleteAssessmentItem>()
  if (!health) return map
  for (const item of health.incomplete) {
    map.set(item.projectId.toLowerCase(), item)
  }
  return map
}

/**
 * Combine incomplete assessments and stale/unscanned projects into one deduplicated Scan Gaps
 * list. Incomplete projects come first; a project that is both incomplete and stale appears once
 * with both signals attached.
 */
export function buildScanGaps(
  staleProjects: readonly StaleProjectItem[],
  health?: AssessmentHealth | null,
): ScanGapItem[] {
  const staleById = new Map<string, StaleProjectItem>()
  for (const stale of staleProjects) {
    staleById.set(stale.projectId.toLowerCase(), stale)
  }

  const seen = new Set<string>()
  const gaps: ScanGapItem[] = []

  for (const incomplete of health?.incomplete ?? []) {
    const key = incomplete.projectId.toLowerCase()
    seen.add(key)
    const stale = staleById.get(key) ?? null
    gaps.push({
      projectId: incomplete.projectId,
      projectName: incomplete.projectName,
      projectSlug: incomplete.projectSlug,
      ownerTeam: stale?.ownerTeam ?? null,
      incomplete,
      stale,
    })
  }

  for (const stale of staleProjects) {
    const key = stale.projectId.toLowerCase()
    if (seen.has(key)) continue
    seen.add(key)
    gaps.push({
      projectId: stale.projectId,
      projectName: stale.name,
      projectSlug: stale.slug,
      ownerTeam: stale.ownerTeam,
      incomplete: null,
      stale,
    })
  }

  return gaps
}

export function formatScopeLine(counts?: DependencyScopeCounts | null): string {
  if (!counts) return ''
  const parts = [
    `${num(counts.production).toLocaleString()} prod`,
    `${num(counts.dev).toLocaleString()} dev`,
    `${num(counts.test).toLocaleString()} test`,
  ]
  const excluded = num(counts.excluded)
  if (excluded > 0) {
    parts.push(`${excluded.toLocaleString()} excluded`)
  }
  return parts.join(' · ')
}
