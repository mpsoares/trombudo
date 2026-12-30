import type { components } from '@/api/schema'

export type BenchmarkCase = components['schemas']['BenchmarkCase']
export type BenchmarkModelSpec = components['schemas']['BenchmarkModelSpec']

export const STARTER_BENCHMARK_CASES: BenchmarkCase[] = [
  {
    caseId: 'sqli-order-by',
    title: 'SQL injection via interpolated ORDER BY',
    filePath: 'src/Controllers/OrdersController.cs',
    diffHunks:
      '@@ -14,5 +14,5 @@\n public string ListOrders(string sortBy) {\n-  var sql = "SELECT id FROM orders ORDER BY created_at";\n+  var sql = $"SELECT id FROM orders ORDER BY {sortBy}";\n   return _db.Query(sql);\n }',
    expectedFindings: [
      {
        filePath: 'src/Controllers/OrdersController.cs',
        startLine: 16,
        endLine: 16,
        category: 'CodeSecurity',
        cweId: 'CWE-89',
      },
    ],
  },
  {
    caseId: 'missing-auth-export',
    title: 'Removed authorization check on export endpoint',
    filePath: 'src/Controllers/ExportController.cs',
    diffHunks:
      '@@ -22,6 +22,5 @@\n public IResult Download(Guid tenantId) {\n-  if (!_auth.CanAccessTenant(User, tenantId)) return Results.Forbid();\n+  // Temporarily bypassed for debugging\n   return Results.File(_exports.Read(tenantId));\n }',
    expectedFindings: [
      {
        filePath: 'src/Controllers/ExportController.cs',
        startLine: 23,
        endLine: 25,
        category: 'CodeSecurity',
        cweId: 'CWE-862',
      },
    ],
  },
  {
    caseId: 'clean-parameterized-query',
    title: 'Clean parameterized lookup (negative case)',
    filePath: 'src/Repositories/InvoiceRepository.cs',
    diffHunks:
      '@@ -10,4 +10,4 @@\n public Invoice? Find(Guid id) {\n+  return _db.QuerySingleOrDefault<Invoice>("SELECT * FROM invoices WHERE id = @id", new { id });\n }',
    expectedFindings: [],
  },
]

export function parseBenchmarkCasesJson(raw: string): BenchmarkCase[] {
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    throw new Error('Cases JSON is not valid JSON.')
  }
  if (!Array.isArray(parsed) || parsed.length === 0) {
    throw new Error('Provide a non-empty JSON array of labeled evaluation cases.')
  }
  if (parsed.some(item => !Array.isArray(item?.expectedFindings))) {
    throw new Error('Every case needs an expectedFindings array. Use [] for a clean case.')
  }
  return parsed as BenchmarkCase[]
}

export function parseModelSpecs(rawLines: string, settings: Pick<BenchmarkModelSpec, 'maxOutputTokens' | 'outputTokenParameter'>): BenchmarkModelSpec[] {
  const lines = rawLines
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0)
  if (lines.length === 0 || lines.length > 5) {
    throw new Error('Enter between 1 and 5 models (one per line).')
  }
  const seen = new Set<string>()
  return lines.map((line) => {
    const parts = line.split(',').map((p) => p.trim())
    if (parts.length > 3) throw new Error('Use at most three columns per model and a decimal point for prices.')
    const model = parts[0] ?? ''
    if (!model) throw new Error('Model name cannot be empty.')
    const key = model.toLowerCase()
    if (seen.has(key)) throw new Error(`Duplicate model '${model}'.`)
    seen.add(key)
    const parsePrice = (val?: string) => {
      if (!val) return null
      const num = Number(val)
      if (!/^(?:\d+(?:\.\d*)?|\.\d+)(?:e[+-]?\d+)?$/i.test(val) || !Number.isFinite(num) || num > 999999.9999)
        throw new Error(`Invalid price '${val}' for model '${model}'.`)
      return num
    }
    return {
      model,
      outputTokenParameter: settings.outputTokenParameter,
      maxOutputTokens: settings.maxOutputTokens,
      temperature: 0,
      inputCostPerMillionUsd: parsePrice(parts[1]),
      outputCostPerMillionUsd: parsePrice(parts[2]),
    }
  })
}

export function benchmarkDetailInterval(summaryStatus: string, detailStatus?: string) {
  // The list can finish one poll before the expanded detail catches up.
  const status = detailStatus ?? summaryStatus
  return status === 'Queued' || status === 'Running' ? 4000 : false
}

export function formatPercent(value: number | string | null | undefined): string {
  if (value === null || value === undefined) return '—'
  const n = Number(value)
  if (!Number.isFinite(n)) return '—'
  return `${Math.round(n * 100)}%`
}

export function formatUsd(value: number | string | null | undefined): string {
  if (value === null || value === undefined) return '—'
  const n = Number(value)
  if (!Number.isFinite(n)) return '—'
  return `$${n.toFixed(n > 0 && n < 0.01 ? 6 : 4)}`
}
