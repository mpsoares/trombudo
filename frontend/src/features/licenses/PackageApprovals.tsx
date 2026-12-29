import { usePageRecovery } from './use-page-recovery'
import { useState } from 'react'
import { hasUnappliedSearch } from './review-state'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Check, Search, Undo2, X } from 'lucide-react'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Textarea } from '@/components/ui/textarea'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { formatDateTime, toNumber } from '@/lib/format'
import { useUrlParam } from '@/lib/router'
import { cn } from '@/lib/utils'
import { ErrorBox, Field, Pager, SampleList, plural, selectorText, statusBadgeClass } from './package-approval-ui'
import { ProjectLookupError, ProjectOptions, projectUnavailable, useProjectOptions } from '@/lib/use-project-options'
import { projectLabel } from '@/lib/project-options'

type Item = components['schemas']['PackageApprovalItem']
type Status = components['schemas']['PackageAuditStatus']
type Permission = components['schemas']['PackagePermissionDecision']
type Kind = components['schemas']['PackageDecisionKind']
type Decision = components['schemas']['PackageDecisionResponse']
type Filter = components['schemas']['PackageReviewFilter']

class ReviewConflict extends Error {}

const PAGE_SIZE = 50
const DECISIONS_PAGE_SIZE = 25
const PERMISSION_LABELS: Record<Permission, string> = { Approved: 'Allowed', Denied: 'Denied', Pending: 'Undecided' }

/** The packages a review is about: ones picked by hand, or everything the filter shows. */
type Selection = { kind: Kind; items?: Item[]; filter?: Filter; reviewToken?: string; count: number; projectId: string }

function useRefreshApprovals() {
  const queryClient = useQueryClient()
  return () => {
    for (const key of ['package-approvals', 'package-decisions', 'audit-logs'])
      void queryClient.invalidateQueries({ queryKey: [key] })
  }
}

export function PackageApprovals() {
  const auth = useAuth()
  // The e-mail about licenses links to the undecided ones. A package can be audited and still have an undecided license.
  const [linked] = useUrlParam('permission')
  const [status, setStatus] = useState<Status | ''>(linked === 'Pending' ? '' : 'Pending')
  const [permission, setPermission] = useState<Permission | ''>(linked === 'Pending' ? 'Pending' : '')
  const [ecosystem, setEcosystem] = useState('')
  const [projectId, setProjectId] = useState('')
  const [license, setLicense] = useState('')
  const [search, setSearch] = useState('')
  const [text, setText] = useState({ search: '', license: '' })
  const [page, setPage] = useState(1)
  const [selectedIds, setSelectedIds] = useState<ReadonlySet<string>>(new Set())
  const [reviewing, setReviewing] = useState<Selection | null>(null)
  const [patternOpen, setPatternOpen] = useState(false)
  const projects = useProjectOptions()

  const filter: Filter = {
    status: status || null, permission: permission || null, ecosystem: ecosystem || null, license: license || null, search: search || null,
  }
  const queue = useQuery({
    queryKey: ['package-approvals', filter, projectId, page],
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/package-approvals', {
        params: {
          query: {
            status: status || undefined, permission: permission || undefined, ecosystem: ecosystem || undefined,
            license: license || undefined, search: search || undefined, projectId: projectId || undefined, page, pageSize: PAGE_SIZE,
          },
        },
      })
      if (error || !data) throw new Error(extractErrorMessage(error, 'Failed to load package approvals'))
      return data
    },
  })

  // Any other list makes the current page and picks meaningless.
  const change = (apply: () => void) => {
    apply()
    setPage(1)
    setSelectedIds(new Set())
  }
  const recovering = usePageRecovery(page, setPage, PAGE_SIZE, queue.data?.totalCount)
  const items = queue.data?.items ?? []
  const total = toNumber(queue.data?.totalCount)
  const selected = items.filter((i) => selectedIds.has(i.packageId))
  const allSelected = items.length > 0 && selected.length === items.length
  const unapplied = hasUnappliedSearch(text, { search, license })
  const stale = unapplied || queue.isFetching || projectUnavailable(projects, projectId)

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader data-tour="licenses.approval-filters" className="space-y-4">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <CardTitle>Package approvals</CardTitle>
              <CardDescription>
                Every new package waits here for an audit, even when its license is allowed. Vulnerabilities are handled
                separately.{!auth.canDecideLicenses && ' (Read-only: only a License Auditor, Auditor or Admin can decide.)'}
              </CardDescription>
            </div>
            {auth.canDecideLicenses && (
              <Button variant="outline" className="shrink-0" onClick={() => setPatternOpen(true)}>Decide by pattern</Button>
            )}
          </div>
          <p className="text-xs text-muted-foreground">
            Pipelines ask the portal about every package. A build fails on a package that is denied here, or whose license a policy
            denies. Waiting for an audit does not fail it by itself. Approving a package overrides the license policy.
          </p>

          <div role="group" aria-label="Audit status" className="flex flex-wrap gap-2">
            {([
              ['Pending', 'Waiting', queue.data?.pending],
              ['Approved', 'Approved', queue.data?.approved],
              ['Denied', 'Denied', queue.data?.denied],
              ['', 'All', undefined],
            ] as const).map(([value, label, count]) => (
              <button
                key={label}
                type="button"
                aria-pressed={status === value}
                onClick={() => change(() => setStatus(value))}
                className={cn('rounded-full border px-3 py-1 text-xs font-medium', status === value ? 'bg-primary text-primary-foreground' : 'hover:bg-muted')}
              >
                {label}{count !== undefined && ` (${toNumber(count)})`}
              </button>
            ))}
          </div>

          <form
            className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3"
            onSubmit={(e) => {
              e.preventDefault()
              change(() => {
                setSearch(text.search.trim())
                setLicense(text.license.trim())
              })
            }}
          >
            <Input aria-label="Package name or version" placeholder="Package or version…" value={text.search}
              onChange={(e) => setText({ ...text, search: e.target.value })} />
            <Input aria-label="License" placeholder="License (e.g. MIT, UNKNOWN)…" value={text.license}
              onChange={(e) => setText({ ...text, license: e.target.value })} />
            <Button type="submit" variant="secondary"><Search className="h-4 w-4" />Search</Button>
            <Select aria-label="Filter by license permission" value={permission} onChange={(e) => change(() => setPermission(e.target.value as Permission | ''))}>
              <option value="">Any permission</option>
              {Object.entries(PERMISSION_LABELS).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
            </Select>
            <Select aria-label="Filter by ecosystem" value={ecosystem} onChange={(e) => change(() => setEcosystem(e.target.value))}>
              <option value="">All ecosystems</option>
              <option value="nuget">nuget</option>
              <option value="npm">npm</option>
            </Select>
            <Select aria-label="Filter by project" value={projectId} onChange={(e) => change(() => setProjectId(e.target.value))}>
              <option value="">All projects</option>
              <ProjectOptions query={projects} selected={projectId} />
            </Select>
          </form>
          {unapplied && <p role="status" className="text-sm text-muted-foreground">Apply the search before deciding on packages.</p>}
          <ProjectLookupError query={projects} />
        </CardHeader>

        <CardContent data-tour="licenses.approval-table">
          {queue.isPending || recovering ? (
            <p className="py-10 text-center text-sm text-muted-foreground">Loading packages…</p>
          ) : queue.isError ? (
            <ErrorBox error={queue.error} />
          ) : items.length === 0 ? (
            <p className="py-10 text-center text-sm text-muted-foreground">
              {status === 'Pending' ? 'No packages are waiting for approval here.' : 'No packages match these filters.'}
            </p>
          ) : (
            <>
              {auth.canDecideLicenses && (
                <div className="mb-3 flex min-h-8 flex-wrap items-center gap-2 text-xs">
                  <span className="text-muted-foreground" aria-live="polite">
                    {selected.length === 0 ? 'Select packages, or decide on everything the filters show:' : `${selected.length} selected`}
                  </span>
                  {(['Approved', 'Denied'] as const).map((kind) => (
                    <Button
                      key={kind}
                      size="sm"
                      variant={kind === 'Approved' ? 'default' : 'outline'}
                      disabled={stale}
                      onClick={() => setReviewing(selected.length > 0
                        ? { kind, items: selected, count: selected.length, projectId }
                        : { kind, filter, reviewToken: queue.data.reviewToken, count: total, projectId })}
                    >
                      {kind === 'Approved' ? <Check className="h-3.5 w-3.5" /> : <X className="h-3.5 w-3.5 text-destructive" />}
                      {kind === 'Approved' ? 'Approve' : 'Deny'} {selected.length > 0 ? 'selected' : `all ${total}`}
                    </Button>
                  ))}
                  {selected.length > 0 && <Button size="sm" variant="ghost" onClick={() => setSelectedIds(new Set())}>Clear</Button>}
                </div>
              )}
              <Table>
                <TableHeader>
                  <TableRow>
                    {auth.canDecideLicenses && (
                      <TableHead className="w-8">
                        <input type="checkbox" disabled={stale} aria-label="Select all packages on this page" checked={allSelected} className="h-3.5 w-3.5 accent-primary"
                          onChange={() => setSelectedIds(allSelected ? new Set() : new Set(items.map((i) => i.packageId)))} />
                      </TableHead>
                    )}
                    <TableHead>Package</TableHead>
                    <TableHead>License</TableHead>
                    <TableHead>Permission</TableHead>
                    <TableHead>Audit</TableHead>
                    <TableHead className="text-right">Projects</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {items.map((item) => (
                    <TableRow key={item.packageId}>
                      {auth.canDecideLicenses && (
                        <TableCell>
                          <input type="checkbox" disabled={stale} aria-label={`Select ${item.name} ${item.version}`} checked={selectedIds.has(item.packageId)} className="h-3.5 w-3.5 accent-primary"
                            onChange={() => setSelectedIds((current) => {
                              const next = new Set(current)
                              if (!next.delete(item.packageId)) next.add(item.packageId)
                              return next
                            })} />
                        </TableCell>
                      )}
                      <TableCell>
                        <span className="break-all font-mono text-sm font-semibold">{item.name}</span>
                        <span className="block text-xs text-muted-foreground">{item.ecosystem} · {item.version}</span>
                      </TableCell>
                      <TableCell className="text-xs">
                        <span className="font-mono">{item.licenses.join(', ')}</span>
                        {item.licenseIdentified && <span className="block text-muted-foreground">from an identification rule</span>}
                      </TableCell>
                      <TableCell>
                        <Badge variant="outline" className={statusBadgeClass(item.permission)}>{PERMISSION_LABELS[item.permission]}</Badge>
                        <span className="block text-xs text-muted-foreground">
                          {item.decidedBy === 'License' ? 'by license policy' : item.decidedBy === 'Package' ? 'by package decision' : 'no rule'}
                        </span>
                      </TableCell>
                      <TableCell>
                        <Badge variant="outline" className={statusBadgeClass(item.auditStatus)}>
                          {item.auditStatus === 'Pending' ? 'Waiting' : item.auditStatus}
                        </Badge>
                        {item.decision && (
                          <span className="block text-xs text-muted-foreground">
                            {item.decision.reviewedBy}, {formatDateTime(item.decision.reviewedAt)}
                          </span>
                        )}
                      </TableCell>
                      <TableCell className="text-right tabular-nums">{toNumber(item.projectCount)}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
              <Pager page={page} pageSize={PAGE_SIZE} total={total} onPage={(p) => { setPage(p); setSelectedIds(new Set()) }} />
            </>
          )}
        </CardContent>
      </Card>

      <Decisions />

      {reviewing && (
        <ReviewDialog
          selection={reviewing}
          onClose={() => setReviewing(null)}
          onReviewed={() => {
            setReviewing(null)
            change(() => {})
          }}
        />
      )}
      {patternOpen && <PatternDialog onClose={() => setPatternOpen(false)} />}
    </div>
  )
}

/** Approving a package beats the license policy, so say so before it happens. */
function OverrideWarning({ denied, total }: { denied: number; total: number }) {
  if (denied === 0) return null
  return (
    <div role="alert" className="rounded-md border border-red-200 bg-red-50 p-3 text-xs text-red-900">
      A license policy denies {denied} of {plural(total, 'package')}. Approving overrides that policy: builds no longer
      fail on the license of {denied === 1 ? 'this package' : 'these packages'}.
    </div>
  )
}

function ReviewDialog({ selection, onClose, onReviewed }: { selection: Selection; onClose: () => void; onReviewed: () => void }) {
  const { kind, items, filter, reviewToken, count, projectId } = selection
  const refresh = useRefreshApprovals()
  const projects = useProjectOptions()
  const [scope, setScope] = useState<'Version' | 'AllVersions'>('Version')
  const [onlyProject, setOnlyProject] = useState(false)
  const [notes, setNotes] = useState('')
  const [evidenceRef, setEvidenceRef] = useState('')
  const approving = kind === 'Approved'
  const verb = approving ? 'Approve' : 'Deny'
  const project = projects.data?.find((p) => p.id === projectId)
  // A review by filter covers pages the auditor has not seen, so ask how many of those packages a license policy denies.
  // Packages denied by a decision are not waiting, so status Pending leaves them out.
  const deniedInFilter = useQuery({
    queryKey: ['package-approvals', 'denied-count', filter, projectId],
    enabled: approving && Boolean(filter) && filter?.permission !== 'Approved' && filter?.permission !== 'Pending'
      && (!filter?.status || filter.status === 'Pending'),
    staleTime: 0,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/package-approvals', {
        params: {
          query: {
            status: 'Pending', permission: 'Denied', ecosystem: filter?.ecosystem ?? undefined,
            license: filter?.license ?? undefined, search: filter?.search ?? undefined, projectId: projectId || undefined, page: 1, pageSize: 1,
          },
        },
      })
      if (error || !data) throw new Error(extractErrorMessage(error, 'Could not check for denied packages.'))
      return toNumber(data.totalCount)
    },
  })
  const overridden = items ? items.filter((i) => i.permission === 'Denied' && i.decidedBy === 'License').length : (deniedInFilter.data ?? 0)
  // The filter's list was worked out for the chosen project, so its count only holds for a decision on that project.
  const projectLocked = Boolean(filter && projectId)

  const review = useMutation({
    mutationFn: async () => {
      const { error, response } = await apiClient.POST('/api/v1/package-approvals/review', {
        body: {
          decision: kind, scope,
          packages: items?.map((i) => ({ packageId: i.packageId, reviewToken: i.reviewToken })) ?? null,
          filter: filter ?? null, reviewToken: reviewToken ?? null,
          projectId: projectLocked || onlyProject ? projectId : null,
          notes: notes.trim() || null, evidenceRef: evidenceRef.trim() || null,
        },
      })
      if (response.status === 409) {
        throw new ReviewConflict(extractErrorMessage(error, 'The package list changed.') + ' Close this dialog and review the refreshed list.')
      }
      if (error) throw new Error(extractErrorMessage(error, 'Failed to save the decision'))
    },
    onSuccess: onReviewed,
    onSettled: refresh,
  })

  const blocked = review.isPending || review.error instanceof ReviewConflict || deniedInFilter.isFetching
    || deniedInFilter.isError || projectUnavailable(projects, projectId)

  return (
    <Dialog open onClose={onClose} title={`${verb} ${plural(count, 'package')}`} className="max-w-2xl"
      description="Recorded in the audit log with your name.">
      <form
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault()
          if (!blocked) review.mutate()
        }}
      >
        {items
          ? <SampleList samples={items.map((i) => ({ ...i, license: i.licenses.join(', ') }))} total={items.length} />
          : <p className="text-sm">This covers every package the filters show now, on all pages.</p>}
        {approving && <OverrideWarning denied={overridden} total={count} />}
        {deniedInFilter.isError && <ErrorBox error={deniedInFilter.error} />}
        <Field id="review-scope" label="Applies to"
          hint={approving
            ? 'If a package later has a different license, the approval stops applying and it returns to this list.'
            : 'A denial applies whatever the license is.'}>
          <Select id="review-scope" value={scope} onChange={(e) => setScope(e.target.value as typeof scope)}>
            <option value="Version">These versions only</option>
            <option value="AllVersions">All versions of these packages, future ones included</option>
          </Select>
        </Field>
        {projectId && (projectLocked
          ? <p className="text-sm">Applies only to {project ? projectLabel(project) : 'the project in the filter'}.</p>
          : (
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={onlyProject} onChange={(e) => setOnlyProject(e.target.checked)} />
              Only for {project ? projectLabel(project) : 'the project in the filter'}
            </label>
          ))}
        <Field id="review-notes" label="Notes">
          <Textarea id="review-notes" maxLength={2000} value={notes} onChange={(e) => setNotes(e.target.value)} />
        </Field>
        <Field id="review-evidence" label="Evidence" hint="A ticket, contract or link.">
          <Input id="review-evidence" maxLength={500} value={evidenceRef} onChange={(e) => setEvidenceRef(e.target.value)} />
        </Field>
        {review.isError && <ErrorBox error={review.error} />}
        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" onClick={onClose}>Cancel</Button>
          <Button type="submit" variant={approving ? 'default' : 'destructive'} disabled={blocked}>
            {review.isPending ? 'Saving…' : `${verb} ${plural(count, 'package')}`}
          </Button>
        </div>
      </form>
    </Dialog>
  )
}

function PatternDialog({ onClose }: { onClose: () => void }) {
  const refresh = useRefreshApprovals()
  const projects = useProjectOptions()
  const [form, setForm] = useState({ ecosystem: 'nuget', namePattern: '', versionPattern: '', decision: 'Approved' as Kind, projectId: '', notes: '', evidenceRef: '' })
  const set = (change: Partial<typeof form>) => {
    setForm({ ...form, ...change })
    preview.reset()
    save.reset()
  }
  const body: components['schemas']['PackageDecisionRequest'] = {
    ...form,
    versionPattern: form.versionPattern.trim() || null, projectId: form.projectId || null,
    notes: form.notes.trim() || null, evidenceRef: form.evidenceRef.trim() || null,
  }
  const preview = useMutation({
    mutationFn: async () => {
      const { data, error } = await apiClient.POST('/api/v1/package-decisions/preview', { body })
      if (error || !data) throw new Error(extractErrorMessage(error, 'Could not preview the decision.'))
      return data
    },
  })
  const save = useMutation({
    mutationFn: async () => {
      const { error, response } = await apiClient.POST('/api/v1/package-decisions', { body: { ...body, reviewToken: preview.data?.reviewToken } })
      if (response.status === 409) {
        throw new ReviewConflict(extractErrorMessage(error, 'The matching packages changed.') + ' Preview the pattern again.')
      }
      if (error) throw new Error(extractErrorMessage(error, 'Could not save the decision.'))
    },
    onError: (error) => {
      if (error instanceof ReviewConflict) {
        preview.reset()
        refresh()
      }
    },
    onSuccess: () => {
      refresh()
      onClose()
    },
  })
  const impact = preview.data
  const matched = toNumber(impact?.matched)
  const approving = form.decision === 'Approved'
  const missingProject = projectUnavailable(projects, form.projectId)
  const nothingToApprove = Boolean(impact) && approving && matched === 0

  return (
    <Dialog open onClose={onClose} title="Decide by pattern" className="max-w-2xl"
      description="One decision for every package a pattern matches, future ones included.">
      <form
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault()
          if (missingProject || nothingToApprove || preview.isPending || save.isPending) return
          if (impact) save.mutate()
          else {
            save.reset()
            preview.mutate()
          }
        }}
      >
        <div className="grid gap-4 sm:grid-cols-[8rem_1fr]">
          <Field id="pattern-ecosystem" label="Ecosystem">
            <Select id="pattern-ecosystem" value={form.ecosystem} onChange={(e) => set({ ecosystem: e.target.value })}>
              <option value="nuget">nuget</option>
              <option value="npm">npm</option>
            </Select>
          </Field>
          <Field id="pattern-name" label="Package name or pattern *" hint="Use * for any ending, such as DevExpress.* or @acme/*">
            <Input id="pattern-name" required maxLength={300} value={form.namePattern} placeholder="DevExpress.*"
              onChange={(e) => set({ namePattern: e.target.value })} />
          </Field>
        </div>
        <div className="grid gap-4 sm:grid-cols-3">
          <Field id="pattern-decision" label="Decision">
            <Select id="pattern-decision" value={form.decision} onChange={(e) => set({ decision: e.target.value as Kind })}>
              <option value="Approved">Approve</option>
              <option value="Denied">Deny</option>
            </Select>
          </Field>
          <Field id="pattern-version" label="Versions">
            <Input id="pattern-version" maxLength={150} value={form.versionPattern} placeholder="All, or 24.1.*"
              onChange={(e) => set({ versionPattern: e.target.value })} />
          </Field>
          <Field id="pattern-project" label="Project">
            <Select id="pattern-project" value={form.projectId} onChange={(e) => set({ projectId: e.target.value })}>
              <option value="">All projects</option>
              <ProjectOptions query={projects} selected={form.projectId} />
            </Select>
          </Field>
        </div>
        <ProjectLookupError query={projects} />
        <Field id="pattern-notes" label="Notes">
          <Textarea id="pattern-notes" maxLength={2000} value={form.notes} onChange={(e) => set({ notes: e.target.value })} />
        </Field>
        <Field id="pattern-evidence" label="Evidence" hint="A ticket, contract or link.">
          <Input id="pattern-evidence" maxLength={500} value={form.evidenceRef} onChange={(e) => set({ evidenceRef: e.target.value })} />
        </Field>
        {impact && (
          <div role="status" className="space-y-2 rounded-md border bg-muted/30 p-3 text-sm">
            <p className="font-medium">
              {nothingToApprove
                ? 'No package in use matches, so there is nothing to approve yet.'
                : `Matches ${plural(matched, 'package')} in ${plural(toNumber(impact.projectCount), 'project')}.`}
            </p>
            {approving && <OverrideWarning denied={toNumber(impact.licenseDenied)} total={matched} />}
            {approving && matched > 0 && (
              <p className="text-xs">
                Covers these licenses: {impact.licenses.join(', ')}. A matching package with any other license still waits for approval.
              </p>
            )}
            <SampleList samples={impact.samples} total={matched} />
          </div>
        )}
        {preview.isError && <ErrorBox error={preview.error} />}
        {save.isError && <ErrorBox error={save.error} />}
        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" onClick={onClose}>Cancel</Button>
          <Button type="submit" variant={impact && !approving ? 'destructive' : 'default'} disabled={missingProject || preview.isPending || save.isPending || nothingToApprove}>
            {impact ? (save.isPending ? 'Saving…' : approving ? 'Approve' : 'Deny') : preview.isPending ? 'Checking…' : 'Preview'}
          </Button>
        </div>
      </form>
    </Dialog>
  )
}

function Decisions() {
  const auth = useAuth()
  const refresh = useRefreshApprovals()
  const [history, setHistory] = useState(false)
  const [page, setPage] = useState(1)
  const [revoking, setRevoking] = useState<Decision | null>(null)
  const decisions = useQuery({
    queryKey: ['package-decisions', history, page],
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/package-decisions', {
        params: { query: { includeHistory: history || undefined, page, pageSize: DECISIONS_PAGE_SIZE } },
      })
      if (error || !data) throw new Error(extractErrorMessage(error, 'Failed to load decisions'))
      return data
    },
  })
  const revoke = useMutation({
    mutationFn: async (id: string) => {
      const { error } = await apiClient.DELETE('/api/v1/package-decisions/{id}', { params: { path: { id } } })
      if (error) throw new Error(extractErrorMessage(error, 'Could not revoke the decision.'))
    },
    onSuccess: () => setRevoking(null),
    onSettled: refresh,
  })
  const recovering = usePageRecovery(page, setPage, DECISIONS_PAGE_SIZE, decisions.data?.totalCount)
  const items = decisions.data?.items ?? []

  return (
    <Card data-tour="licenses.decisions">
      <CardHeader className="flex flex-col gap-3 space-y-0 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <CardTitle className="text-base">Decisions</CardTitle>
          <CardDescription>Who approved or denied what. A project's decision comes before one for all projects.</CardDescription>
        </div>
        <label className="flex shrink-0 items-center gap-2 text-xs font-medium">
          <input type="checkbox" checked={history} onChange={(e) => { setHistory(e.target.checked); setPage(1) }} />
          Show replaced and revoked
        </label>
      </CardHeader>
      <CardContent>
        {decisions.isPending || recovering ? (
          <p className="py-6 text-center text-sm text-muted-foreground">Loading decisions…</p>
        ) : decisions.isError ? (
          <ErrorBox error={decisions.error} />
        ) : items.length === 0 ? (
          <p className="py-6 text-center text-sm text-muted-foreground">No decisions yet.</p>
        ) : (
          <>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Packages</TableHead>
                  <TableHead>Decision</TableHead>
                  <TableHead>Scope</TableHead>
                  <TableHead>Notes</TableHead>
                  <TableHead>Reviewed</TableHead>
                  {auth.canDecideLicenses && <TableHead className="text-right">Actions</TableHead>}
                </TableRow>
              </TableHeader>
              <TableBody>
                {items.map((d) => (
                  <TableRow key={d.id} className={d.revokedAt ? 'text-muted-foreground' : undefined}>
                    <TableCell>
                      <span className="break-all font-mono text-sm">{selectorText(d)}</span>
                      <span className="block text-xs text-muted-foreground">
                        {d.versionPattern ? '' : 'All versions'}
                        {d.decision === 'Approved' && `${d.versionPattern ? '' : ' · '}${d.licensesAtReview.join(', ')}`}
                      </span>
                    </TableCell>
                    <TableCell>
                      <Badge variant="outline" className={d.revokedAt ? undefined : statusBadgeClass(d.decision)}>{d.decision}</Badge>
                      {d.revokedAt && <span className="block text-xs">ended {formatDateTime(d.revokedAt)} by {d.revokedBy}</span>}
                    </TableCell>
                    <TableCell><Badge variant={d.projectSlug ? 'outline' : 'secondary'}>{d.projectSlug ?? 'All projects'}</Badge></TableCell>
                    <TableCell className="max-w-xs text-xs">
                      {d.notes}
                      {d.evidenceRef && <span className="block break-all text-muted-foreground">{d.evidenceRef}</span>}
                    </TableCell>
                    <TableCell className="text-xs text-muted-foreground">
                      {d.reviewedBy}<span className="block">{formatDateTime(d.reviewedAt)}</span>
                    </TableCell>
                    {auth.canDecideLicenses && (
                      <TableCell className="text-right">
                        {!d.revokedAt && (
                          <Button variant="ghost" size="sm" disabled={decisions.isFetching} aria-label={`Revoke the decision for ${selectorText(d)}`}
                            onClick={() => { revoke.reset(); setRevoking(d) }}>
                            <Undo2 className="h-4 w-4" />Revoke
                          </Button>
                        )}
                      </TableCell>
                    )}
                  </TableRow>
                ))}
              </TableBody>
            </Table>
            <Pager page={page} pageSize={DECISIONS_PAGE_SIZE} total={decisions.data.totalCount} onPage={setPage} />
          </>
        )}
      </CardContent>
      {revoking && (
        <Dialog open onClose={() => setRevoking(null)} title="Revoke decision" description={`${selectorText(revoking)} · ${revoking.decision}`}>
          <div className="space-y-4 text-sm">
            <p>These packages wait for approval again unless another decision covers them. The decision stays in the history.</p>
            {revoke.isError && <ErrorBox error={revoke.error} />}
            <div className="flex justify-end gap-2">
              <Button variant="outline" onClick={() => setRevoking(null)}>Cancel</Button>
              <Button variant="destructive" disabled={revoke.isPending} onClick={() => revoke.mutate(revoking.id)}>
                {revoke.isPending ? 'Revoking…' : 'Revoke'}
              </Button>
            </div>
          </div>
        </Dialog>
      )}
    </Card>
  )
}
