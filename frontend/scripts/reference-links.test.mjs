import assert from 'node:assert/strict'
import test from 'node:test'
import { referenceLinks } from '../src/lib/reference-links.ts'

test('CVE and GHSA references include the primary record and OSV', () => {
  assert.deepEqual(referenceLinks('cve-2021-23337', false).map(link => link.url), [
    'https://nvd.nist.gov/vuln/detail/CVE-2021-23337',
    'https://osv.dev/vulnerability/CVE-2021-23337',
  ])
  assert.deepEqual(referenceLinks('GHSA-35jh-r3h4-6jhm', false).map(link => link.url), [
    'https://github.com/advisories/GHSA-35jh-r3h4-6jhm',
    'https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm',
  ])
})

test('OSV-only advisories and SPDX licenses have one destination', () => {
  for (const id of ['OSV-2024-3', 'RUSTSEC-2022-0022', 'PYSEC-2024-14', 'MAL-2025-123']) {
    assert.deepEqual(referenceLinks(id, false), [{ source: 'OSV', url: `https://osv.dev/vulnerability/${id}` }])
  }
  assert.deepEqual(referenceLinks('MIT', true), [{ source: 'SPDX', url: 'https://spdx.org/licenses/MIT.html' }])
})

test('unsupported references remain plain text', () => {
  for (const id of ['UNKNOWN', 'LicenseRef-Internal', 'MIT OR ISC', 'UNLICENSED', 'MIT/../foo', 'NOASSERTION']) {
    assert.deepEqual(referenceLinks(id, true), [])
  }
  for (const id of ['CVE-2021-1', 'unrelated', 'CVE-2021-1234?test', 'MAL-123/../foo', 'GHSA-a-b-c']) {
    assert.deepEqual(referenceLinks(id, false), [])
  }
})
