import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  formatPercent,
  formatUsd,
  parseBenchmarkCasesJson,
  parseModelSpecs,
  STARTER_BENCHMARK_CASES,
} from './benchmark-utils.ts'

test('starter benchmark template includes positive and negative labeled cases', () => {
  const json = JSON.stringify(STARTER_BENCHMARK_CASES)
  const cases = parseBenchmarkCasesJson(json)
  assert.equal(cases.length, 3)
  assert.equal(cases.filter((c) => c.expectedFindings.length > 0).length, 2)
  assert.equal(cases.filter((c) => c.expectedFindings.length === 0).length, 1)
  assert.throws(() => parseBenchmarkCasesJson('[]'), /non-empty/)
  assert.throws(() => parseBenchmarkCasesJson('not-json'), /valid JSON/)
})

test('model spec parser accepts optional pricing and rejects duplicates or excess models', () => {
  const specs = parseModelSpecs('google/gemini-2.5-flash, 0.3, 2.5\nopenai/gpt-4.1-mini')
  assert.equal(specs.length, 2)
  assert.equal(specs[0].model, 'google/gemini-2.5-flash')
  assert.equal(specs[0].inputCostPerMillionUsd, 0.3)
  assert.equal(specs[0].outputCostPerMillionUsd, 2.5)
  assert.equal(specs[1].inputCostPerMillionUsd, null)
  assert.throws(() => parseModelSpecs('a\nA'), /Duplicate/)
  assert.throws(() => parseModelSpecs('m1\nm2\nm3\nm4\nm5\nm6'), /1 and 5/)
  assert.equal(formatPercent(0.754), '75%')
  assert.equal(formatPercent(null), '—')
  assert.equal(formatUsd(0.01234), '$0.0123')
})
