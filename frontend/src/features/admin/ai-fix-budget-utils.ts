export const MIN_AI_FIX_DAILY_REQUESTS = 1
export const MAX_AI_FIX_DAILY_REQUESTS = 500

export function validateAiFixBudgetInput(
  rawMonthly: string,
  rawDaily: string,
): { ok: true; monthlyTokenLimit: number; dailyRequestLimit: number | null } | { ok: false; error: string } {
  const trimmedMonthly = rawMonthly.trim()
  if (!/^\d+$/.test(trimmedMonthly)) {
    return { ok: false, error: 'Monthly token budget must be a non-negative whole number (0 disables AI Fix).' }
  }
  const monthlyTokenLimit = Number(trimmedMonthly)
  if (!Number.isSafeInteger(monthlyTokenLimit) || monthlyTokenLimit < 0) {
    return { ok: false, error: 'Monthly token budget must be a non-negative whole number.' }
  }

  const trimmedDaily = rawDaily.trim()
  if (trimmedDaily === '') {
    return { ok: true, monthlyTokenLimit, dailyRequestLimit: null }
  }
  if (!/^\d+$/.test(trimmedDaily)) {
    return {
      ok: false,
      error: `Daily request limit must be blank (unlimited) or a whole number between ${MIN_AI_FIX_DAILY_REQUESTS} and ${MAX_AI_FIX_DAILY_REQUESTS}.`,
    }
  }
  const dailyRequestLimit = Number.parseInt(trimmedDaily, 10)
  if (dailyRequestLimit < MIN_AI_FIX_DAILY_REQUESTS || dailyRequestLimit > MAX_AI_FIX_DAILY_REQUESTS) {
    return {
      ok: false,
      error: `Daily request limit must be between ${MIN_AI_FIX_DAILY_REQUESTS} and ${MAX_AI_FIX_DAILY_REQUESTS}, or blank for unlimited.`,
    }
  }

  return { ok: true, monthlyTokenLimit, dailyRequestLimit }
}

export function formatUserAiFixBudget(
  monthlyLimit: number | string | null | undefined,
  monthlyUsed: number | string | null | undefined,
  dailyLimit: number | string | null | undefined,
): { enabled: boolean; summary: string; dailyLabel: string } {
  const limit = Number(monthlyLimit ?? 0)
  const used = Number(monthlyUsed ?? 0)
  if (limit <= 0) {
    return { enabled: false, summary: 'Off', dailyLabel: '—' }
  }
  const dailyLabel = dailyLimit == null ? 'Unlimited/day' : `${Number(dailyLimit).toLocaleString('en-US')}/day`
  return {
    enabled: true,
    summary: `${used.toLocaleString('en-US')} / ${limit.toLocaleString('en-US')}`,
    dailyLabel,
  }
}
