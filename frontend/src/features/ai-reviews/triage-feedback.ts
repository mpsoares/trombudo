import type { components } from '../../api/schema'

type Pattern = components['schemas']['AiReviewFalsePositivePattern']

export function validationFor(status: string, previous?: string | null) {
  if (status === 'Confirmed' || status === 'FalsePositive') return status
  return previous === 'Confirmed' ? 'Confirmed' : 'Unknown'
}

// Only allow fixed templates and structured identifiers into a proposed instruction.
const cwe = /^CWE-[0-9]{1,6}$/
export function suggestionKey(pattern: Pattern) {
  if (pattern.category === 'DependencyRisk') return 'dependency'
  return cwe.test(pattern.identifier) ? pattern.identifier : 'code'
}

export function suggestedInstruction(key: string | null): string | null {
  if (key === 'dependency') return 'For dependency risks, verify the affected package and version against the advisory and explain which changed usage makes it relevant.'
  if (key === 'code' || (key && cwe.test(key))) {
    const subject = key === 'code' ? 'code security findings' : key + ' findings'
    return 'For ' + subject + ', trace the input to the affected operation and check existing safeguards. Explain why those safeguards are insufficient.'
  }
  return null
}
