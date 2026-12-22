import { useEffect, useMemo, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { ChevronDown, Flame, Layers, Search, X } from 'lucide-react'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { severityBadgeClass, toNumber } from '@/lib/format'

export type ComponentClassification = components['schemas']['ComponentClassification']
export type ProjectComponentItem = components['schemas']['ProjectComponentItem']
export type FindingComponentRef = components['schemas']['FindingComponentRef']

export function classificationLabel(classification: ComponentClassification): string {
  switch (classification) {
    case 'Test':
      return 'Test'
    case 'DevOnly':
      return 'Dev-only'
    default:
      return 'Production'
  }
}

export function classificationBadgeClass(classification: ComponentClassification): string {
  switch (classification) {
    case 'Test':
      return 'border-violet-200 bg-violet-50 text-violet-800'
    case 'DevOnly':
      return 'border-sky-200 bg-sky-50 text-sky-800'
    default:
      return 'border-emerald-200 bg-emerald-50 text-emerald-800'
  }
}

export function pathTail(path: string): string {
  const trimmed = path.trim()
  if (!trimmed) return 'Unattributed'
  const parts = trimmed.split('/').filter(Boolean)
  if (parts.length <= 1) return trimmed
  const file = parts[parts.length - 1]
  if (file.toLowerCase() === 'package.json' && parts.length >= 2) {
    return `${parts[parts.length - 2]}/${file}`
  }
  return file
}

export function totalComponentOpenFindings(counts: components['schemas']['ComponentFindingCounts']): number {
  return (
    toNumber(counts.critical) +
    toNumber(counts.high) +
    toNumber(counts.medium) +
    toNumber(counts.low) +
    toNumber(counts.unknown)
  )
}

export function ComponentClassificationBadge({
  classification,
  overridden = false,
  title,
}: {
  classification: ComponentClassification
  overridden?: boolean
  title?: string
}) {
  return (
    <span className="inline-flex items-center gap-1" title={title}>
      <Badge variant="outline" className={`text-[11px] ${classificationBadgeClass(classification)}`}>
        {classificationLabel(classification)}
      </Badge>
      {overridden && (
        <Badge
          variant="outline"
          className="border-amber-200 bg-amber-50 text-[10px] font-normal text-amber-800"
        >
          overridden
        </Badge>
      )}
    </span>
  )
}

export function FindingComponentChips({
  components: refs,
  componentCount,
}: {
  components?: FindingComponentRef[] | null
  componentCount: number
}) {
  const list = refs ?? []
  if (list.length === 0 && componentCount === 0) {
    return <span className="text-xs text-muted-foreground">—</span>
  }
  const visible = list.slice(0, 2)
  const extra = Math.max(0, componentCount - visible.length)
  return (
    <div className="flex flex-wrap items-center gap-1">
      {visible.map((c) => (
        <Badge
          key={c.id}
          variant="outline"
          title={`${c.path || c.name} (${classificationLabel(c.effective)}${c.isDirect ? ', direct' : ', transitive'})`}
          className={`max-w-[160px] truncate font-mono text-[11px] ${classificationBadgeClass(c.effective)}`}
        >
          {pathTail(c.path)}
        </Badge>
      ))}
      {extra > 0 && (
        <Badge variant="secondary" className="text-[11px]">
          +{extra}
        </Badge>
      )}
    </div>
  )
}

export interface SolutionBucket {
  key: string
  label: string
  hint?: string
  isUnattributed?: boolean
  components: ProjectComponentItem[]
}

export function groupComponentsBySolution(items: ProjectComponentItem[]): SolutionBucket[] {
  const unattributed: ProjectComponentItem[] = []
  const bySolution = new Map<string, ProjectComponentItem[]>()
  const noSolution: ProjectComponentItem[] = []

  for (const item of items) {
    if (item.kind === 'Unattributed') {
      unattributed.push(item)
      continue
    }

    const groups =
      item.solutionPaths.length > 0
        ? item.solutionPaths
        : item.workspaceRoot
          ? [item.workspaceRoot]
          : []

    if (groups.length === 0) {
      noSolution.push(item)
      continue
    }

    for (const g of groups) {
      const existing = bySolution.get(g) ?? []
      existing.push(item)
      bySolution.set(g, existing)
    }
  }

  const buckets: SolutionBucket[] = []
  if (unattributed.length > 0) {
    buckets.push({
      key: '__unattributed__',
      label: 'Unattributed',
      hint: 'Run a scan from the repository root to attribute these findings',
      isUnattributed: true,
      components: unattributed,
    })
  }

  for (const key of Array.from(bySolution.keys()).sort((a, b) => a.localeCompare(b))) {
    buckets.push({
      key,
      label: key,
      components: bySolution.get(key)!,
    })
  }

  if (noSolution.length > 0) {
    buckets.push({
      key: '__no_solution__',
      label: 'No solution',
      components: noSolution,
    })
  }

  return buckets
}

/**
 * Open findings of a group, each counted once. Null when a filter hides part of the group, because the total would then
 * describe components that are not on screen.
 */
export function groupOpenFindingCount(
  bucket: SolutionBucket,
  groups: components['schemas']['ProjectComponentGroupSummary'][],
): number | null {
  if (bucket.components.length === 1) return totalComponentOpenFindings(bucket.components[0].openFindings)
  const path = bucket.key === '__no_solution__' ? '' : bucket.key
  const group = groups.find((g) => g.path.toLowerCase() === path.toLowerCase())
  return group && toNumber(group.componentCount) === bucket.components.length
    ? toNumber(group.openFindingCount)
    : null
}

export function ComponentSeverityChips({ item }: { item: ProjectComponentItem }) {
  const crit = toNumber(item.openFindings.critical)
  const high = toNumber(item.openFindings.high)
  const med = toNumber(item.openFindings.medium)
  const low = toNumber(item.openFindings.low)
  const kev = toNumber(item.openFindings.kev)
  const total = totalComponentOpenFindings(item.openFindings)

  if (total === 0) {
    return <span className="text-xs text-muted-foreground">0 open</span>
  }

  return (
    <div className="flex flex-wrap items-center gap-1">
      {kev > 0 && (
        <Badge variant="outline" className="gap-0.5 border-red-300 bg-red-50 text-[11px] text-red-700">
          <Flame className="h-3 w-3" />
          {kev} KEV
        </Badge>
      )}
      {crit > 0 && (
        <Badge variant="outline" className={`text-[11px] ${severityBadgeClass('Critical')}`}>
          {crit} Crit
        </Badge>
      )}
      {high > 0 && (
        <Badge variant="outline" className={`text-[11px] ${severityBadgeClass('High')}`}>
          {high} High
        </Badge>
      )}
      {med > 0 && (
        <Badge variant="outline" className={`text-[11px] ${severityBadgeClass('Medium')}`}>
          {med} Med
        </Badge>
      )}
      {low > 0 && (
        <Badge variant="outline" className={`text-[11px] ${severityBadgeClass('Low')}`}>
          {low} Low
        </Badge>
      )}
    </div>
  )
}

export function useProjectComponents(projectId: string, status: 'active' | 'removed' | 'all' = 'active') {
  return useQuery({
    queryKey: ['projects', projectId, 'components', status],
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/projects/{id}/components', {
        params: { path: { id: projectId }, query: { status } },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load components'))
      }
      return data
    },
  })
}

export function ComponentMultiSelect({
  projectId,
  selectedIds,
  onChange,
}: {
  projectId: string
  selectedIds: string[]
  onChange: (nextIds: string[]) => void
}) {
  const [open, setOpen] = useState(false)
  const [filter, setFilter] = useState('')
  const containerRef = useRef<HTMLDivElement>(null)

  const componentsQuery = useProjectComponents(projectId, 'active')
  const items = componentsQuery.data?.items ?? []

  useEffect(() => {
    if (!open) return
    const handleClick = (e: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setOpen(false)
      }
    }
    document.addEventListener('mousedown', handleClick)
    return () => document.removeEventListener('mousedown', handleClick)
  }, [open])

  const filteredBuckets = useMemo(() => {
    const q = filter.trim().toLowerCase()
    const matching = q
      ? items.filter(
          (c) =>
            c.name.toLowerCase().includes(q) ||
            c.path.toLowerCase().includes(q) ||
            c.solutionPaths.some((s) => s.toLowerCase().includes(q)),
        )
      : items
    return groupComponentsBySolution(matching)
  }, [items, filter])

  if (items.length === 0 && !componentsQuery.isPending) {
    return null
  }

  const toggle = (id: string) => {
    if (selectedIds.includes(id)) {
      onChange(selectedIds.filter((x) => x !== id))
    } else {
      onChange([...selectedIds, id])
    }
  }

  const buttonLabel =
    selectedIds.length === 0
      ? 'All components'
      : selectedIds.length === 1
        ? pathTail(items.find((i) => i.id === selectedIds[0])?.path ?? '1 component')
        : `${selectedIds.length} components`

  return (
    <div ref={containerRef} className="relative">
      <button
        type="button"
        aria-label="Filter by component"
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
        className="flex h-9 w-full items-center justify-between gap-2 rounded-md border border-input bg-background px-3 text-sm text-foreground shadow-sm hover:bg-accent/40"
      >
        <span className="inline-flex min-w-0 items-center gap-1.5 truncate">
          <Layers className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
          <span className="truncate">{buttonLabel}</span>
        </span>
        <ChevronDown className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
      </button>

      {open && (
        <div className="absolute left-0 z-30 mt-1 w-80 rounded-md border bg-card p-2 shadow-lg">
          <div className="flex items-center gap-1.5 pb-2">
            <div className="relative flex-1">
              <Search className="pointer-events-none absolute left-2 top-2.5 h-3.5 w-3.5 text-muted-foreground" />
              <Input
                value={filter}
                onChange={(e) => setFilter(e.target.value)}
                placeholder="Search components…"
                className="h-8 pl-7 text-xs"
              />
            </div>
            {selectedIds.length > 0 && (
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="h-8 px-2 text-xs"
                onClick={() => onChange([])}
              >
                <X className="h-3 w-3" />
                Clear
              </Button>
            )}
          </div>

          <div className="max-h-64 space-y-2 overflow-y-auto pr-1">
            {filteredBuckets.length === 0 ? (
              <p className="py-4 text-center text-xs text-muted-foreground">No matching components.</p>
            ) : (
              filteredBuckets.map((bucket) => (
                <div key={bucket.key} className="space-y-1">
                  <p className="truncate px-1 text-[11px] font-semibold text-muted-foreground">
                    {bucket.label}
                  </p>
                  {bucket.components.map((c) => {
                    const checked = selectedIds.includes(c.id)
                    return (
                      <label
                        key={`${bucket.key}-${c.id}`}
                        className="flex cursor-pointer items-center justify-between gap-2 rounded px-1.5 py-1 text-xs hover:bg-muted/60"
                      >
                        <span className="flex min-w-0 items-center gap-2">
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() => toggle(c.id)}
                            className="h-3.5 w-3.5 shrink-0 rounded border-input"
                          />
                          <span className="truncate font-mono" title={c.path || c.name}>
                            {c.path || c.name}
                          </span>
                        </span>
                        <Badge
                          variant="outline"
                          className={`shrink-0 text-[10px] ${classificationBadgeClass(c.effective)}`}
                        >
                          {classificationLabel(c.effective)}
                        </Badge>
                      </label>
                    )
                  })}
                </div>
              ))
            )}
          </div>
        </div>
      )}
    </div>
  )
}
