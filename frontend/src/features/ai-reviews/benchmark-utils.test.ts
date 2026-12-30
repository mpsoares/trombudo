import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  benchmarkDetailInterval,
  formatPercent,
  formatUsd,
  parseBenchmarkCasesJson,
  parseModelSpecs as parse,
  STARTER_BENCHMARK_CASES,
} from './benchmark-utils.ts'

const parseModelSpecs = (text: string) => parse(text, { maxOutputTokens: 10000, outputTokenParameter: 'max_completion_tokens' })

test('expanded results refresh through the last case even when the summary finishes first', () => {
  assert.equal(benchmarkDetailInterval('Running'), 4000)
  assert.equal(benchmarkDetailInterval('Completed', 'Running'), 4000)
  assert.equal(benchmarkDetailInterval('Failed', 'Queued'), 4000)
  assert.equal(benchmarkDetailInterval('Running', 'Completed'), false)
  assert.equal(benchmarkDetailInterval('Failed', 'Failed'), false)
})

test('starter benchmark template includes positive and negative labeled cases', () => {
  const json = JSON.stringify(STARTER_BENCHMARK_CASES)
  const cases = parseBenchmarkCasesJson(json)
  assert.equal(cases.length, 3)
  assert.equal(cases.filter((c) => c.expectedFindings.length > 0).length, 2)
  assert.equal(cases.filter((c) => c.expectedFindings.length === 0).length, 1)
  assert.throws(() => parseBenchmarkCasesJson('[]'), /non-empty/)
  assert.throws(() => parseBenchmarkCasesJson('not-json'), /valid JSON/)
  assert.throws(() => parseBenchmarkCasesJson('[{"caseId":"unlabeled"}]'), /expectedFindings/)
  assert.throws(() => parseBenchmarkCasesJson('[{"expectedFindings":null}]'), /expectedFindings/)
})

test('malformed model prices are rejected instead of silently shifting columns', () => {
  for (const row of ['demo,0,20,1,50', 'demo,0x10,0', 'demo,1,2,extra', 'demo,1000000,0']) {
    assert.throws(() => parseModelSpecs(row), /price|columns/i)
  }
  assert.equal(parseModelSpecs('demo,,0.25')[0].outputCostPerMillionUsd, 0.25)
})

test('small benchmark costs retain the six decimal places available from the API', () => {
  assert.equal(formatUsd('0.000040'), '$0.000040')
  assert.equal(formatUsd(0.000001), '$0.000001')
  assert.equal(formatUsd(0.009999), '$0.009999')
  assert.equal(formatUsd(0.01), '$0.0100')
  assert.equal(formatUsd(0), '$0.0000')
})

test('model spec parser accepts optional pricing and rejects duplicates or excess models', () => {
  const specs = parseModelSpecs('google/gemini-2.5-flash, 0.3, 2.5\nopenai/gpt-4.1-mini')
  assert.equal(specs.length, 2)
  assert.ok(specs.every(s => s.maxOutputTokens === 10000 && s.outputTokenParameter === 'max_completion_tokens'))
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
