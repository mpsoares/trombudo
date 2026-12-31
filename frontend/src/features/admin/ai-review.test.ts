import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { components } from '@/api/schema'
import { probeDraft, providerDraft } from './ai-review.ts'

const saved: components['schemas']['AiReviewSettingsResponse'] = {
  enabled: false, baseUrl: 'https://provider.invalid/v1', model: 'test', hasApiKey: true,
  authHeaderName: 'Authorization', outputTokenParameter: 'max_tokens', temperature: 0,
  snippetRetentionMode: 'MetadataOnly', snippetRetentionDays: 30, apiVersionQuery: 'v1',
  monthlyTokenLimit: 2000000, maxFilesPerReview: 15, maxDiffBytes: 40960, maxOutputTokens: 4000,
  allowCodeContext: false, maxContextBytes: 16384, maxContextEntries: 10,
  inputCostPerMillionUsd: null, outputCostPerMillionUsd: null, customOrgGuidance: null,
  aiFixMonthlyTokenLimit: 0, aiFixModel: null, aiFixMaxOutputTokens: 4000, aiFixMaxPatchFiles: 8, aiFixMaxPayloadBytes: 65536,
}

function form() {
  const fields = new FormData()
  for (const [name, value] of Object.entries(saved)) {
    if (value != null && typeof value !== 'boolean') fields.set(name, String(value))
  }
  return fields
}

test('saving the existing provider preserves its key and omits response fields', () => {
  const fields = form()
  fields.set('apiKey', '')
  fields.set('temperature', '')
  fields.set('allowCodeContext', 'on')
  fields.delete('apiVersionQuery')
  const draft = providerDraft(saved, fields)
  assert.equal(draft.apiKey, null)
  assert.equal(draft.clearApiKey, false)
  assert.equal(draft.allowCodeContext, true)
  assert.equal(draft.maxContextBytes, '16384')
  assert.equal(draft.maxContextEntries, '10')
  assert.equal('hasApiKey' in draft, false)
  const probe = probeDraft(saved, draft)
  assert.equal(probe.temperature, null)
  assert.equal(probe.apiVersionQuery, '')
  assert.equal('customOrgGuidance' in probe, false)
})

test('changing the URL requires a fresh key or explicit removal and never probes with the old key', () => {
  const fields = form()
  fields.set('baseUrl', 'https://other.invalid/')
  assert.throws(() => providerDraft(saved, fields), /new API key/)
  fields.set('clearApiKey', 'on')
  const cleared = providerDraft(saved, fields)
  assert.equal(cleared.clearApiKey, true)
  assert.throws(() => probeDraft(saved, cleared), /keyless/)
  fields.delete('clearApiKey')
  fields.set('apiKey', 'synthetic')
  fields.set('authHeaderName', 'api-key')
  const probe = probeDraft(saved, providerDraft(saved, fields))
  assert.equal(probe.apiKey, 'synthetic')
  assert.equal(probe.authHeaderName, 'api-key')
})

test('a keyless private provider can be saved before testing', () => {
  const initial = { ...saved, baseUrl: null, hasApiKey: false }
  const draft = providerDraft(initial, form())
  assert.equal(draft.apiKey, null)
  assert.throws(() => probeDraft(initial, draft), /keyless/)
  assert.equal(probeDraft({ ...saved, hasApiKey: false }, draft).apiKey, null)
})

test('developer AI Fix pool settings serialize and clearing aiFixModel sends an empty string', () => {
  const withModel = { ...saved, aiFixMonthlyTokenLimit: 500000, aiFixModel: 'coder-v1' }
  const fields = form()
  fields.set('aiFixMonthlyTokenLimit', '1000000')
  fields.set('aiFixModel', '')
  fields.set('aiFixMaxOutputTokens', '8000')
  fields.set('aiFixMaxPatchFiles', '10')
  fields.set('aiFixMaxPayloadBytes', '131072')
  const draft = providerDraft(withModel, fields)
  assert.equal(draft.aiFixMonthlyTokenLimit, '1000000')
  assert.equal(draft.aiFixModel, '')
  assert.equal(draft.aiFixMaxOutputTokens, '8000')
  assert.equal(draft.aiFixMaxPatchFiles, '10')
  assert.equal(draft.aiFixMaxPayloadBytes, '131072')
})
