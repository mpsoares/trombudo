import type { components } from '@/api/schema'

type Settings = components['schemas']['AiReviewSettingsResponse']

export function providerDraft(saved: Settings, fields: FormData): components['schemas']['UpdateAiReviewSettings'] {
  const text = (name: string) => String(fields.get(name) ?? '').trim() || null
  const baseUrl = text('baseUrl')
  const apiKey = text('apiKey')
  const clearApiKey = fields.has('clearApiKey')
  if (saved.baseUrl && saved.baseUrl !== baseUrl && !apiKey && !clearApiKey) {
    throw new Error('The base URL changed. Enter a new API key or explicitly clear the previous key.')
  }
  return {
    enabled: fields.has('enabled'),
    baseUrl, apiKey, clearApiKey,
    model: text('model'),
    authHeaderName: text('authHeaderName') ?? 'Authorization',
    apiVersionQuery: text('apiVersionQuery'),
    outputTokenParameter: text('outputTokenParameter')!,
    temperature: text('temperature'),
    snippetRetentionMode: text('snippetRetentionMode')!,
    snippetRetentionDays: text('snippetRetentionDays')!,
    monthlyTokenLimit: text('monthlyTokenLimit')!,
    maxDiffBytes: text('maxDiffBytes')!,
    maxFilesPerReview: text('maxFilesPerReview')!,
    maxOutputTokens: text('maxOutputTokens')!,
    allowCodeContext: fields.has('allowCodeContext'),
    maxContextBytes: text('maxContextBytes')!,
    maxContextEntries: text('maxContextEntries')!,
    inputCostPerMillionUsd: text('inputCostPerMillionUsd'),
    outputCostPerMillionUsd: text('outputCostPerMillionUsd'),
    customOrgGuidance: text('customOrgGuidance'),
    aiFixMonthlyTokenLimit: text('aiFixMonthlyTokenLimit') ?? String(saved.aiFixMonthlyTokenLimit ?? 0),
    aiFixModel: fields.has('aiFixModel') ? (text('aiFixModel') ?? '') : (saved.aiFixModel ?? ''),
    aiFixMaxOutputTokens: text('aiFixMaxOutputTokens') ?? String(saved.aiFixMaxOutputTokens ?? 4000),
    aiFixMaxPatchFiles: text('aiFixMaxPatchFiles') ?? String(saved.aiFixMaxPatchFiles ?? 8),
    aiFixMaxPayloadBytes: text('aiFixMaxPayloadBytes') ?? String(saved.aiFixMaxPayloadBytes ?? 65536),
  }
}

export function probeDraft(saved: Settings, draft: components['schemas']['UpdateAiReviewSettings']): components['schemas']['ConnectionRequest'] {
  const { baseUrl, apiKey, model, authHeaderName, apiVersionQuery, temperature, outputTokenParameter } = draft
  if (!baseUrl || !model) throw new Error('Enter a base URL and model before testing.')
  if (draft.clearApiKey || (baseUrl !== saved.baseUrl && !apiKey)) {
    throw new Error('Enter a key for this URL or save the keyless configuration before testing.')
  }
  return { baseUrl, apiKey, model, authHeaderName, apiVersionQuery: apiVersionQuery ?? '', temperature, outputTokenParameter }
}
