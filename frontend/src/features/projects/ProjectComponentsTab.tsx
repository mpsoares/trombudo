import { useMemo, useState } from 'react'
import { ArrowLeft, ChevronDown, ChevronRight, FolderTree, Search, SlidersHorizontal } from 'lucide-react'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { ProjectFindingsTable } from '@/features/findings/ProjectFindingsTable'
import { ClassifyComponentsDialog } from '@/features/projects/ClassifyComponentsDialog'
import {
  ComponentClassificationBadge,
  ComponentSeverityChips,
  groupComponentsBySolution,
  groupOpenFindingCount,
  pathTail,
  useProjectComponents,
  type ProjectComponentItem,
} from '@/features/projects/ComponentPrimitives'
import { ProjectDependenciesTab } from '@/features/projects/ProjectDependenciesTab'
import { useAuth } from '@/lib/auth-context'
import { formatDateTime, toNumber } from '@/lib/format'
import { Link } from '@/lib/router'

type ProjectDetailResponse = components['schemas']['ProjectDetailResponse']
type TypeFilter = '' | 'Production' | 'unreviewed' | 'Test' | 'DevOnly' | 'overridden'
type StatusFilter = 'active' | 'removed' | 'all'

const KIND_LABELS: Record<ProjectComponentItem['kind'], string> = {
  DotnetProject: '.NET',
  NpmPackage: 'npm',
  NuGetPackagesConfig: 'packages.config',
  Other: 'Other',
  Unattributed: 'Unattributed',
}

/** The CLI falls back to Production when it finds no sign of a test or dev-only project, so nobody has confirmed the type. */
function isUnreviewedProduction(c: ProjectComponentItem): boolean {
  return (
    c.kind !== 'Unattributed' &&
    c.effective === 'Production' &&
    c.override == null &&
    c.suggestedReason === 'default'
  )
}

function matchesType(c: ProjectComponentItem, filter: TypeFilter): boolean {
  if (filter === '') return true
  if (filter === 'unreviewed') return isUnreviewedProduction(c)
  if (filter === 'overridden') return c.override != null
  return c.effective === filter
}

function typeExplanation(c: ProjectComponentItem): string {
  if (c.override != null) {
    return `Set by ${c.overriddenBy ?? 'a user'} on ${formatDateTime(c.overriddenAt)}${c.overrideReason ? `: ${c.overrideReason}` : ''}`
  }
  return c.suggestedReason === 'default'
    ? 'Production by default: the CLI found no sign of a test or dev-only project'
    : `Detected by the CLI: ${c.suggestedReason ?? 'no reason given'}`
}

function componentUrl(projectId: string, componentId?: string): string {
  const base = `/projects/${projectId}?tab=components`
  return componentId ? `${base}&component=${componentId}` : base
}

export function ProjectComponentsTab({
  project,
  componentId,
}: {
  project: ProjectDetailResponse
  componentId: string | null
}) {
  return componentId ? (
    <ComponentDetail key={componentId} project={project} componentId={componentId} />
  ) : (
    <ComponentList project={project} />
  )
}

function Notice({ text, onDismiss }: { text: string; onDismiss: () => void }) {
  return (
    <div
      role="status"
      className="flex items-center justify-between rounded-md border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-800"
    >
      <span>{text}</span>
      <Button variant="ghost" size="sm" onClick={onDismiss}>
        Dismiss
      </Button>
    </div>
  )
}

function ErrorBox({ error }: { error: unknown }) {
  return (
    <div className="rounded-md border border-destructive/30 bg-destructive/5 p-4 text-sm text-destructive">
      {error instanceof Error ? error.message : 'Failed to load components'}
    </div>
  )
}

function ComponentList({ project }: { project: ProjectDetailResponse }) {
  const auth = useAuth()
  const canClassify = auth.isAdmin || auth.isAuditor
  const [search, setSearch] = useState('')
  const [typeFilter, setTypeFilter] = useState<TypeFilter>('')
  const [kindFilter, setKindFilter] = useState<ProjectComponentItem['kind'] | ''>('')
  const [status, setStatus] = useState<StatusFilter>('active')
  const [toggled, setToggled] = useState<Set<string>>(() => new Set())
  const [selectedIds, setSelectedIds] = useState<Set<string>>(() => new Set())
  const [classifying, setClassifying] = useState<ProjectComponentItem[] | null>(null)
  const [notice, setNotice] = useState<string | null>(null)

  const query = useProjectComponents(project.id, status)
  const items = useMemo(() => query.data?.items ?? [], [query.data])

  const visible = useMemo(() => {
    const q = search.trim().toLowerCase()
    return items.filter(
      (c) =>
        matchesType(c, typeFilter) &&
        (kindFilter === '' || c.kind === kindFilter) &&
        (q === '' ||
          c.name.toLowerCase().includes(q) ||
          c.path.toLowerCase().includes(q) ||
          c.solutionPaths.some((s) => s.toLowerCase().includes(q))),
    )
  }, [items, search, typeFilter, kindFilter])

  const buckets = useMemo(() => groupComponentsBySolution(visible), [visible])
  // Narrowed results open by themselves; the full list starts collapsed. A click flips either.
  const openByDefault = search.trim() !== '' || typeFilter !== '' || kindFilter !== '' || buckets.length === 1

  // Only what is on screen can be changed, so a filter never hides part of a selection.
  const selected = visible.filter((c) => selectedIds.has(c.id) && c.kind !== 'Unattributed')
  const kinds = Array.from(new Set(items.map((c) => c.kind)))
  const count = (filter: TypeFilter) => items.filter((c) => matchesType(c, filter)).length

  const setSelection = (ids: string[], on: boolean) =>
    setSelectedIds((prev) => {
      const next = new Set(prev)
      for (const id of ids) {
        if (on) next.add(id)
        else next.delete(id)
      }
      return next
    })

  const resetToggles = () => setToggled(new Set())

  if (query.isPending) {
    return <p className="py-10 text-center text-sm text-muted-foreground">Loading components…</p>
  }
  if (query.isError) {
    return <ErrorBox error={query.error} />
  }

  return (
    <Card data-tour="project.component-list">
      <CardHeader className="space-y-4">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div>
            <CardTitle>Components</CardTitle>
            <CardDescription>
              Every .NET project and npm package found in this repository, grouped by solution or npm
              workspace. Open one to see its own findings and packages.
            </CardDescription>
          </div>
          {canClassify && (
            <Button
              type="button"
              size="sm"
              disabled={selected.length === 0}
              onClick={() => setClassifying(selected)}
            >
              <SlidersHorizontal className="h-4 w-4" />
              Change type{selected.length > 0 ? ` (${selected.length})` : ''}
            </Button>
          )}
        </div>

        {notice && <Notice text={notice} onDismiss={() => setNotice(null)} />}

        <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-5">
          <div className="relative sm:col-span-2">
            <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
            <Input
              aria-label="Search components"
              value={search}
              onChange={(e) => {
                setSearch(e.target.value)
                resetToggles()
              }}
              placeholder="Component, path or solution…"
              className="pl-8"
            />
          </div>
          <Select
            aria-label="Filter by type"
            value={typeFilter}
            onChange={(e) => {
              setTypeFilter(e.target.value as TypeFilter)
              resetToggles()
            }}
          >
            <option value="">All types ({items.length})</option>
            <option value="Production">Production ({count('Production')})</option>
            <option value="unreviewed">Production by default ({count('unreviewed')})</option>
            <option value="Test">Test ({count('Test')})</option>
            <option value="DevOnly">Dev-only ({count('DevOnly')})</option>
            <option value="overridden">Changed in the portal ({count('overridden')})</option>
          </Select>
          <Select
            aria-label="Filter by kind"
            value={kindFilter}
            onChange={(e) => {
              setKindFilter(e.target.value as ProjectComponentItem['kind'] | '')
              resetToggles()
            }}
          >
            <option value="">All kinds</option>
            {kinds.map((kind) => (
              <option key={kind} value={kind}>
                {KIND_LABELS[kind]} ({items.filter((c) => c.kind === kind).length})
              </option>
            ))}
          </Select>
          <Select
            aria-label="Filter by status"
            value={status}
            onChange={(e) => {
              setStatus(e.target.value as StatusFilter)
              setSelectedIds(new Set())
              resetToggles()
            }}
          >
            <option value="active">In the latest scan</option>
            <option value="removed">Removed</option>
            <option value="all">All</option>
          </Select>
        </div>

        {typeFilter === 'unreviewed' && (
          <p className="text-xs text-muted-foreground">
            The CLI found no sign that these are test or dev-only projects, so it assumed Production. Set a
            type to confirm or correct it.
          </p>
        )}
      </CardHeader>

      <CardContent className="space-y-3">
        {buckets.length === 0 && (
          <p className="py-10 text-center text-sm text-muted-foreground">
            {items.length > 0
              ? 'No components match the filters.'
              : status === 'removed'
                ? 'No components were removed.'
                : 'This project has no component data yet. It appears after a scan with Tromba CLI 0.35.0 or later.'}
          </p>
        )}

        {buckets.map((bucket) => {
          const open = toggled.has(bucket.key) !== openByDefault
          const ids = bucket.components.filter((c) => c.kind !== 'Unattributed').map((c) => c.id)
          const selectedHere = ids.filter((id) => selectedIds.has(id)).length
          const openFindings = groupOpenFindingCount(bucket, query.data.groups)
          return (
            <div key={bucket.key} className="overflow-hidden rounded-lg border bg-card">
              <div className="flex items-center gap-2 bg-muted/30 px-3">
                {canClassify && (
                  <input
                    type="checkbox"
                    aria-label={`Select all components in ${bucket.label}`}
                    disabled={ids.length === 0}
                    checked={ids.length > 0 && selectedHere === ids.length}
                    ref={(el) => {
                      if (el) el.indeterminate = selectedHere > 0 && selectedHere < ids.length
                    }}
                    onChange={(e) => setSelection(ids, e.target.checked)}
                    className="h-3.5 w-3.5 shrink-0 rounded border-input"
                  />
                )}
                <button
                  type="button"
                  aria-expanded={open}
                  onClick={() =>
                    setToggled((prev) => {
                      const next = new Set(prev)
                      if (!next.delete(bucket.key)) next.add(bucket.key)
                      return next
                    })
                  }
                  className="flex min-w-0 flex-1 flex-wrap items-center justify-between gap-2 py-3 text-left"
                >
                  <span className="flex min-w-0 items-center gap-2">
                    {open ? (
                      <ChevronDown className="h-4 w-4 shrink-0 text-muted-foreground" />
                    ) : (
                      <ChevronRight className="h-4 w-4 shrink-0 text-muted-foreground" />
                    )}
                    <FolderTree className="h-4 w-4 shrink-0 text-primary" />
                    <span className="min-w-0">
                      <span className="block text-sm font-semibold [overflow-wrap:anywhere]">
                        {pathTail(bucket.label)}
                      </span>
                      {pathTail(bucket.label) !== bucket.label && (
                        <span className="block truncate font-mono text-[11px] text-muted-foreground">
                          {bucket.label}
                        </span>
                      )}
                      {bucket.hint && (
                        <span className="block text-xs text-muted-foreground">{bucket.hint}</span>
                      )}
                    </span>
                  </span>
                  <span className="flex items-center gap-2 text-xs text-muted-foreground">
                    <Badge variant="secondary">
                      {bucket.components.length} component{bucket.components.length === 1 ? '' : 's'}
                    </Badge>
                    {openFindings !== null && <span>{openFindings} open</span>}
                  </span>
                </button>
              </div>

              {open && (
                <ul className="divide-y border-t">
                  {bucket.components.map((c) => (
                    <li key={c.id} className="flex items-start gap-3 px-3 py-2.5 sm:pl-6">
                      {canClassify && (
                        <input
                          type="checkbox"
                          aria-label={`Select ${c.path || c.name}`}
                          disabled={c.kind === 'Unattributed'}
                          checked={c.kind !== 'Unattributed' && selectedIds.has(c.id)}
                          onChange={(e) => setSelection([c.id], e.target.checked)}
                          className="mt-1 h-3.5 w-3.5 shrink-0 rounded border-input"
                        />
                      )}
                      <div className="flex min-w-0 flex-1 flex-col items-start gap-2 sm:flex-row">
                        <div className="min-w-0 flex-1 space-y-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <Link
                              to={componentUrl(project.id, c.id)}
                              className="min-w-0 text-sm font-medium text-primary [overflow-wrap:anywhere] hover:underline"
                            >
                              {c.name}
                            </Link>
                            <ComponentClassificationBadge
                              classification={c.effective}
                              overridden={c.override != null}
                              title={typeExplanation(c)}
                            />
                            {c.status === 'Removed' && <Badge variant="outline">Removed</Badge>}
                          </div>
                          <p className="break-all font-mono text-[11px] text-muted-foreground">{c.path}</p>
                          <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                            <span>{KIND_LABELS[c.kind]}</span>
                            <span>· {toNumber(c.packageCount)} packages</span>
                            <ComponentSeverityChips item={c} />
                          </div>
                        </div>
                        {canClassify && c.kind !== 'Unattributed' && (
                          <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            aria-label={`Change type of ${c.name}`}
                            onClick={() => setClassifying([c])}
                          >
                            Change type
                          </Button>
                        )}
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )
        })}
      </CardContent>

      {classifying && (
        <ClassifyComponentsDialog
          projectId={project.id}
          slaIncludesNonProduction={project.slaIncludesNonProduction}
          components={classifying}
          onClose={() => setClassifying(null)}
          onDone={(message) => {
            setClassifying(null)
            setSelectedIds(new Set())
            setNotice(message)
          }}
        />
      )}
    </Card>
  )
}

function ComponentDetail({
  project,
  componentId,
}: {
  project: ProjectDetailResponse
  componentId: string
}) {
  const auth = useAuth()
  const [view, setView] = useState<'findings' | 'packages'>('findings')
  const [classifying, setClassifying] = useState(false)
  const [notice, setNotice] = useState<string | null>(null)
  const query = useProjectComponents(project.id, 'all')
  const component = query.data?.items.find((c) => c.id === componentId)

  const back = (
    <Link
      to={componentUrl(project.id)}
      className="inline-flex items-center gap-1.5 text-xs font-medium text-muted-foreground hover:text-foreground"
    >
      <ArrowLeft className="h-3.5 w-3.5" />
      All components
    </Link>
  )

  if (query.isPending) {
    return <p className="py-10 text-center text-sm text-muted-foreground">Loading component…</p>
  }
  if (query.isError || !component) {
    return (
      <div className="space-y-4">
        {back}
        <ErrorBox error={query.error ?? new Error('This component is not part of this project.')} />
      </div>
    )
  }

  const groups =
    component.solutionPaths.length > 0
      ? component.solutionPaths
      : component.workspaceRoot
        ? [component.workspaceRoot]
        : []

  return (
    <div className="space-y-4">
      {back}
      {notice && <Notice text={notice} onDismiss={() => setNotice(null)} />}

      <Card data-tour="project.component">
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div className="min-w-0 space-y-1.5">
            <CardTitle className="[overflow-wrap:anywhere]">{component.name}</CardTitle>
            <p className="break-all font-mono text-xs text-muted-foreground">{component.path}</p>
            <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
              <ComponentClassificationBadge
                classification={component.effective}
                overridden={component.override != null}
              />
              <span>{typeExplanation(component)}</span>
            </div>
          </div>
          {(auth.isAdmin || auth.isAuditor) && component.kind !== 'Unattributed' && (
            <Button type="button" variant="outline" size="sm" onClick={() => setClassifying(true)}>
              <SlidersHorizontal className="h-4 w-4" />
              Change type
            </Button>
          )}
        </CardHeader>
        <CardContent className="grid gap-3 text-xs sm:grid-cols-2 lg:grid-cols-4">
          <div>
            <p className="text-muted-foreground">Kind</p>
            <p className="font-medium">{KIND_LABELS[component.kind]}</p>
          </div>
          <div className="min-w-0">
            <p className="text-muted-foreground">Solution or workspace</p>
            {groups.length === 0 ? (
              <p className="font-medium">None</p>
            ) : (
              groups.map((g) => (
                <p key={g} className="break-all font-mono">
                  {g}
                </p>
              ))
            )}
          </div>
          <div>
            <p className="text-muted-foreground">Open findings</p>
            <ComponentSeverityChips item={component} />
          </div>
          <div>
            <p className="text-muted-foreground">
              {component.status === 'Removed' ? 'Removed, last seen' : 'Last seen'}
            </p>
            <p className="font-medium">{formatDateTime(component.lastSeenAt)}</p>
          </div>
        </CardContent>
      </Card>

      <div className="inline-flex rounded-md border bg-muted/30 p-0.5" role="group" aria-label="Component view">
        {(['findings', 'packages'] as const).map((v) => (
          <Button
            key={v}
            type="button"
            size="sm"
            variant={view === v ? 'default' : 'ghost'}
            aria-pressed={view === v}
            className="h-7 px-2.5 text-xs"
            onClick={() => setView(v)}
          >
            {v === 'findings' ? 'Findings' : `Packages (${toNumber(component.packageCount)})`}
          </Button>
        ))}
      </div>

      {view === 'findings' ? (
        <ProjectFindingsTable
          projectId={project.id}
          slaIncludesNonProduction={project.slaIncludesNonProduction}
          componentId={component.id}
        />
      ) : (
        <ProjectDependenciesTab projectId={project.id} componentId={component.id} />
      )}

      {classifying && (
        <ClassifyComponentsDialog
          projectId={project.id}
          slaIncludesNonProduction={project.slaIncludesNonProduction}
          components={[component]}
          onClose={() => setClassifying(false)}
          onDone={(message) => {
            setClassifying(false)
            setNotice(message)
          }}
        />
      )}
    </div>
  )
}

/** Overview entry point: without it nobody learns that the repository can be drilled into. */
export function ProjectComponentsSummary({ projectId }: { projectId: string }) {
  const query = useProjectComponents(projectId, 'active')
  const items = (query.data?.items ?? []).filter((c) => c.kind !== 'Unattributed')
  if (items.length === 0) return null
  const solutions = query.data?.solutions.length ?? 0
  const stats = [
    ['Production', items.filter((c) => c.effective === 'Production').length],
    ['Test', items.filter((c) => c.effective === 'Test').length],
    ['Dev-only', items.filter((c) => c.effective === 'DevOnly').length],
  ] as const
  return (
    <Card data-tour="project.components-summary">
      <CardContent className="flex flex-wrap items-center justify-between gap-3 p-4">
        <div className="flex items-start gap-3">
          <FolderTree className="mt-0.5 h-5 w-5 shrink-0 text-primary" />
          <div>
            <p className="text-sm font-semibold">
              {items.length} component{items.length === 1 ? '' : 's'}
              {solutions > 0 ? ` in ${solutions} solution${solutions === 1 ? '' : 's'}` : ''}
            </p>
            <p className="text-xs text-muted-foreground">
              {stats.map(([label, n]) => `${n} ${label}`).join(' · ')}
            </p>
          </div>
        </div>
        <Link
          to={componentUrl(projectId)}
          className="inline-flex h-8 items-center gap-1 rounded-md border bg-background px-3 text-xs font-medium hover:bg-accent"
        >
          Browse components
          <ChevronRight className="h-3.5 w-3.5" />
        </Link>
      </CardContent>
    </Card>
  )
}
