import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  buildIncompleteMap,
  buildScanGaps,
  formatScopeLine,
  shouldShowIncompleteBanner,
  type AssessmentHealth,
  type StaleProjectItem,
} from './dashboard-posture.ts'

const emptyHealth: AssessmentHealth = {
  complete: 0,
  partial: 0,
  failed: 0,
  filteredView: 0,
  notReported: 5,
  incompleteProjects: 0,
  unconfirmedFindings: 0,
  incomplete: [],
}

const partialHealth: AssessmentHealth = {
  complete: 1,
  partial: 1,
  failed: 0,
  filteredView: 0,
  notReported: 4,
  incompleteProjects: 1,
  unconfirmedFindings: 93,
  incomplete: [
    {
      projectId: 'proj-1',
      projectSlug: 'tromba',
      projectName: 'tromba',
      status: 'Partial',
      reportView: 'full',
      assessedAt: '2026-12-26T23:36:00Z',
      unconfirmedFindings: 93,
    },
  ],
}

const staleList: StaleProjectItem[] = [
  {
    projectId: 'PROJ-1',
    slug: 'tromba',
    name: 'tromba',
    criticalityTier: 'Experimental',
    groupName: 'Internal',
    ownerTeam: 'Platform',
    lastScanAt: '2026-12-01T10:00:00Z',
    daysSinceLastScan: 29,
  },
  {
    projectId: 'proj-2',
    slug: 'legacy-api',
    name: 'Legacy API',
    criticalityTier: 'Tier2',
    groupName: 'Core',
    ownerTeam: null,
    lastScanAt: null,
    daysSinceLastScan: null,
  },
]

test('incomplete banner stays hidden when only notReported or complete projects exist', () => {
  assert.equal(shouldShowIncompleteBanner(null), false)
  assert.equal(shouldShowIncompleteBanner(emptyHealth), false)
  assert.equal(shouldShowIncompleteBanner(partialHealth), true)
})

test('buildScanGaps puts incomplete projects first and deduplicates projects that are both incomplete and stale', () => {
  const gaps = buildScanGaps(staleList, partialHealth)
  assert.equal(gaps.length, 2)

  assert.equal(gaps[0].projectId, 'proj-1')
  assert.equal(gaps[0].ownerTeam, 'Platform')
  assert.ok(gaps[0].incomplete)
  assert.ok(gaps[0].stale)

  assert.equal(gaps[1].projectId, 'proj-2')
  assert.equal(gaps[1].incomplete, null)
  assert.ok(gaps[1].stale)

  const map = buildIncompleteMap(partialHealth)
  assert.equal(map.get('proj-1')?.unconfirmedFindings, 93)
})

test('formatScopeLine formats prod/dev/test counts and includes excluded only when non-zero', () => {
  assert.equal(
    formatScopeLine({ production: 204, dev: 182, test: 264, excluded: 0 }),
    '204 prod · 182 dev · 264 test',
  )
  assert.equal(
    formatScopeLine({ production: 174, dev: 21, test: 0, excluded: 3 }),
    '174 prod · 21 dev · 0 test · 3 excluded',
  )
  assert.equal(formatScopeLine(null), '')
})
