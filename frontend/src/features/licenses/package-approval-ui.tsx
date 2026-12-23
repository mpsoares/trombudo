import { useQuery } from '@tanstack/react-query'
import type { components } from '@/api/schema'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { toNumber } from '@/lib/format'

type Status = components['schemas']['PackageAuditStatus'] | components['schemas']['PackagePermissionDecision']

export function statusBadgeClass(status: Status): string {
  switch (status) {
    case 'Approved':
      return 'border-emerald-200 bg-emerald-50 text-emerald-800'
    case 'Denied':
      return 'border-red-200 bg-red-50 text-red-800'
    default:
      return 'border-amber-200 bg-amber-50 text-amber-800'
  }
}

export function plural(count: number, one: string, many = `${one}s`): string {
  return `${count} ${count === 1 ? one : many}`
}

export function selectorText(rule: { ecosystem: string; namePattern: string; versionPattern?: string | null }): string {
  return `${rule.ecosystem}:${rule.namePattern}${rule.versionPattern ? `@${rule.versionPattern}` : ''}`
}

export function useProjectOptions(enabled = true) {
  return useQuery({
    queryKey: ['projects', 'selector'],
    enabled,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/projects', { params: { query: { page: 1, pageSize: 200 } } })
      if (error || !data) throw new Error(extractErrorMessage(error, 'Failed to load projects'))
      return data.items
    },
  })
}

export function ErrorBox({ error }: { error: Error }) {
  return (
    <div role="alert" className="rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive">
      {error.message}
    </div>
  )
}

export function Field({ id, label, hint, children }: { id: string; label: string; hint?: string; children: React.ReactNode }) {
  return (
    <div className="space-y-1.5">
      <label htmlFor={id} className="text-sm font-medium">
        {label}
      </label>
      {children}
      {hint && <p className="text-xs text-muted-foreground">{hint}</p>}
    </div>
  )
}

export function SampleList({ samples, total }: { samples: components['schemas']['PackageSample'][]; total: number }) {
  if (samples.length === 0) return null
  return (
    <ul tabIndex={0} aria-label="Matching packages" className="max-h-48 divide-y overflow-y-auto rounded-md border text-xs">
      {samples.map((p) => (
        <li key={`${p.ecosystem}:${p.name}@${p.version}`} className="flex flex-wrap justify-between gap-2 px-3 py-1.5">
          <code className="break-all">{p.ecosystem}:{p.name}@{p.version}</code>
          <span className="text-muted-foreground">{p.license}</span>
        </li>
      ))}
      {total > samples.length && <li className="px-3 py-1.5 text-muted-foreground">and {total - samples.length} more</li>}
    </ul>
  )
}

export function Pager({ page, pageSize, total, onPage }: {
  page: number
  pageSize: number
  total: number | string | undefined
  onPage: (page: number) => void
}) {
  const count = toNumber(total)
  const pages = Math.max(1, Math.ceil(count / pageSize))
  if (pages <= 1) return null
  const button = 'rounded-md border px-3 py-1.5 font-medium hover:bg-muted disabled:pointer-events-none disabled:opacity-50'
  return (
    <div className="mt-4 flex items-center justify-between border-t pt-4 text-xs text-muted-foreground">
      <span>Page {page} of {pages} ({count} total)</span>
      <div className="flex gap-2">
        <button type="button" className={button} disabled={page <= 1} onClick={() => onPage(page - 1)}>Previous</button>
        <button type="button" className={button} disabled={page >= pages} onClick={() => onPage(page + 1)}>Next</button>
      </div>
    </div>
  )
}
