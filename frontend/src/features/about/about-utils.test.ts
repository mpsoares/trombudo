import assert from 'node:assert/strict'
import test from 'node:test'
import {
  DEFAULT_OPEN_SECTIONS,
  filterNoticesText,
  formatVersionSummary,
  resolveFrontendVersion,
} from './about-utils.ts'

test('default collapsible state expands only About', () => {
  assert.equal(DEFAULT_OPEN_SECTIONS.about, true)
  assert.equal(DEFAULT_OPEN_SECTIONS.versions, false)
  assert.equal(DEFAULT_OPEN_SECTIONS.modules, false)
  assert.equal(DEFAULT_OPEN_SECTIONS.license, false)
  assert.equal(DEFAULT_OPEN_SECTIONS.notices, false)
})

test('resolveFrontendVersion falls back to 0.0.0-dev', () => {
  assert.equal(resolveFrontendVersion(undefined), '0.0.0-dev')
  assert.equal(resolveFrontendVersion('   '), '0.0.0-dev')
  assert.equal(resolveFrontendVersion(' 0.41.2 '), '0.41.2')
})

test('formatVersionSummary formats versions with optional commit SHA', () => {
  const withSha = formatVersionSummary(
    {
      portalApi: '0.41.2',
      commitSha: '09cad09',
      dotnetRuntime: '.NET 10.0.5',
      postgresVersion: '17.4',
    },
    '0.41.2',
  )
  assert.equal(
    withSha,
    [
      'Tromba Portal API: 0.41.2',
      'Commit: 09cad09',
      'Frontend: 0.41.2',
      '.NET Runtime: .NET 10.0.5',
      'PostgreSQL: 17.4',
    ].join('\n'),
  )

  const withoutSha = formatVersionSummary(
    {
      portalApi: '0.0.0-dev',
      commitSha: null,
      dotnetRuntime: '.NET 10.0.5',
      postgresVersion: null,
    },
    '',
  )
  assert.doesNotMatch(withoutSha, /Commit:/)
  assert.match(withoutSha, /PostgreSQL: Unavailable/)
})

test('filterNoticesText filters lines case-insensitively and preserves full text when empty', () => {
  const sample = [
    'THIRD-PARTY SOFTWARE NOTICES',
    '- react 19.2.0 (npm) — MIT',
    '- Npgsql 10.0.1 (NuGet) — PostgreSQL',
    '- lucide-react 0.544.0 (npm) — ISC',
  ].join('\n')

  const unfiltered = filterNoticesText(sample, '   ')
  assert.equal(unfiltered.isFiltered, false)
  assert.equal(unfiltered.text, sample)
  assert.equal(unfiltered.matchedLines, 4)

  const filtered = filterNoticesText(sample, 'react')
  assert.equal(filtered.isFiltered, true)
  assert.equal(filtered.matchedLines, 2)
  assert.match(filtered.text, /react 19\.2\.0/)
  assert.match(filtered.text, /lucide-react 0\.544\.0/)
  assert.doesNotMatch(filtered.text, /Npgsql/)
})
