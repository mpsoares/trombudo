import { Fragment, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { ChevronDown, ChevronRight, FileText, Search } from 'lucide-react'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { cn } from '@/lib/utils'
import { formatDateOnly, toNumber } from '@/lib/format'

type LicenseInventoryItem = components['schemas']['LicenseInventoryItem']
type LicenseCurationDetail = components['schemas']['LicenseCurationDetail']
type LicenseCurationStatus = components['schemas']['LicenseCurationStatus']

const PAGE_SIZE = 25

/** Obligations that need a person to look, as opposed to a routine duty such as attribution. */
const NEEDS_ATTENTION = new Set(['disclose-source', 'network-copyleft', 'commercial-review', 'manual-review'])

const CURATION_CLASSES: Record<LicenseCurationStatus, string> = {
  Curated: 'border-sky-200 bg-sky-50 text-sky-800',
  Preserved: 'border-border bg-muted text-muted-foreground',
  Conflict: 'border-red-200 bg-red-50 text-red-800',
  Overdue: 'border-amber-200 bg-amber-50 text-amber-800',
  Expired: 'border-border bg-muted text-muted-foreground',
}

const CURATION_MEANINGS: Record<LicenseCurationStatus, string> = {
  Curated: 'A curation rule filled in a missing or unknown license.',
  Preserved: "The package's own declaration already matched the rule, so it was kept.",
  Conflict:
    'Two rules of equal priority disagreed, or the declared license differs from the rule. The detected license was kept and needs a decision.',
  Overdue: "The rule's review date had passed when the CLI scanned, so it was not applied.",
  Expired: "The rule's expiry date had passed when the CLI scanned, so it was not applied.",
}

/** Open curation work first: the ones a reviewer has to act on. */
const CURATION_FILTERS: Array<{ value: string; label: string }> = [
  { value: '', label: 'Any curation' },
  { value: 'conflict', label: 'Conflicts' },
  { value: 'overdue', label: 'Overdue at scan' },
  { value: 'expired', label: 'Expired rules' },
  { value: 'curated', label: 'Curated' },
  { value: 'preserved', label: 'Preserved' },
  { value: 'none', label: 'No curation rule' },
]

function ObligationChip({ id, meaning }: { id: string; meaning?: string }) {
  return (
    <Badge
      variant="outline"
      title={meaning}
      className={cn(
        'px-1.5 py-0 font-mono text-[10px] font-medium',
        NEEDS_ATTENTION.has(id) ? 'border-amber-200 bg-amber-50 text-amber-900' : 'text-muted-foreground',
      )}
    >
      {id}
    </Badge>
  )
}

function CurationChips({ curation }: { curation: LicenseCurationDetail }) {
  return (
    <div className="flex flex-wrap items-center gap-1">
      <Badge
        variant="outline"
        title={CURATION_MEANINGS[curation.status]}
        className={cn('px-1.5 py-0 text-[10px]', CURATION_CLASSES[curation.status])}
      >
        {curation.status}
      </Badge>
      {curation.reviewOverdue && curation.status !== 'Overdue' && (
        <Badge
          variant="outline"
          title="The review date has passed. The CLI stops applying the rule at its next scan."
          className="border-amber-200 bg-amber-50 px-1.5 py-0 text-[10px] text-amber-800"
        >
          Review overdue since {formatDateOnly(curation.reviewBy)}
        </Badge>
      )}
      {curation.expiryPassed && curation.status !== 'Expired' && (
        <Badge
          variant="outline"
          title="The expiry date has passed. The CLI stops applying the rule at its next scan."
          className="border-border bg-muted px-1.5 py-0 text-[10px] text-muted-foreground"
        >
          Rule expired {formatDateOnly(curation.expires)}
        </Badge>
      )}
    </div>
  )
}

function CurationDetails({ curation }: { curation: LicenseCurationDetail }) {
  const rows: Array<[string, string | null | undefined]> = [
    ['Detected license', curation.detectedLicense],
    ['Detected from', curation.detectedSource],
    ['Rule', curation.rule],
    ['Rule version', curation.ruleVersion],
    ['Catalog', curation.catalog],
    ['Proposed license', curation.replacement],
    ['Applies when', curation.when],
    ['Review by', curation.reviewBy ? formatDateOnly(curation.reviewBy) : null],
    ['Expires', curation.expires ? formatDateOnly(curation.expires) : null],
    ['Reason', curation.reason],
    ['Author', curation.author],
    ['Reference', curation.reference],
  ]
  return (
    <dl className="grid gap-x-6 gap-y-1 text-xs sm:grid-cols-2 lg:grid-cols-3">
      {rows
        .filter(([, value]) => value)
        .map(([label, value]) => (
          <div key={label} className="min-w-0">
            <dt className="text-muted-foreground">{label}</dt>
            <dd className="break-words font-medium">{value}</dd>
          </div>
        ))}
    </dl>
  )
}

function LicenseTextDialog({
  target,
  onClose,
}: {
  target: { title: string; sha256: string } | null
  onClose: () => void
}) {
  const textQuery = useQuery({
    queryKey: ['license-text', target?.sha256],
    enabled: Boolean(target),
    staleTime: Infinity,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/license-texts/{sha256}', {
        params: { path: { sha256: target!.sha256 } },
      })
      if (error || !data) throw new Error(extractErrorMessage(error, 'Failed to load the text'))
      return data
    },
  })

  return (
    <Dialog
      open={Boolean(target)}
      onClose={onClose}
      title={target?.title ?? ''}
      description="Upstream text uploaded by the Tromba CLI, stored once per distinct content."
    >
      {textQuery.isPending ? (
        <p className="py-6 text-center text-sm text-muted-foreground">Loading…</p>
      ) : textQuery.isError ? (
        <div className="rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive">
          {textQuery.error instanceof Error ? textQuery.error.message : 'Failed to load the text'}
        </div>
      ) : (
        <div className="space-y-2">
          <p className="break-all font-mono text-[11px] text-muted-foreground">
            SHA-256 {textQuery.data.sha256} · {toNumber(textQuery.data.sizeBytes).toLocaleString()} bytes
          </p>
          {/* Uploaded text is untrusted: React escapes it, and it is only ever shown as plain text. */}
          <pre className="max-h-96 overflow-auto whitespace-pre-wrap break-words rounded-md border bg-muted/40 p-3 text-xs">
            {textQuery.data.content}
          </pre>
        </div>
      )}
    </Dialog>
  )
}

export function LicenseInventory() {
  const [projectId, setProjectId] = useState('')
  const [searchInput, setSearchInput] = useState('')
  const [submittedSearch, setSubmittedSearch] = useState('')
  const [licenseInput, setLicenseInput] = useState('')
  const [submittedLicense, setSubmittedLicense] = useState('')
  const [obligation, setObligation] = useState('')
  const [curation, setCuration] = useState('')
  const [reviewOverdue, setReviewOverdue] = useState(false)
  const [page, setPage] = useState(1)
  const [expanded, setExpanded] = useState<Set<string>>(new Set())
  const [textTarget, setTextTarget] = useState<{ title: string; sha256: string } | null>(null)

  const projectsQuery = useQuery({
    queryKey: ['projects', 'selector'],
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/projects', {
        params: { query: { page: 1, pageSize: 200 } },
      })
      if (error || !data) throw new Error(extractErrorMessage(error, 'Failed to load projects'))
      return data.items
    },
  })

  const summaryQuery = useQuery({
    queryKey: ['license-inventory', 'summary', projectId],
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/licenses/inventory/summary', {
        params: { query: { projectId: projectId || undefined } },
      })
      if (error || !data) throw new Error(extractErrorMessage(error, 'Failed to load the license summary'))
      return data
    },
  })

  const inventoryQuery = useQuery({
    queryKey: [
      'license-inventory',
      { projectId, search: submittedSearch, license: submittedLicense, obligation, curation, reviewOverdue, page },
    ],
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/licenses/inventory', {
        params: {
          query: {
            projectId: projectId || undefined,
            search: submittedSearch || undefined,
            license: submittedLicense || undefined,
            obligation: obligation || undefined,
            curation: curation || undefined,
            reviewOverdue: reviewOverdue ? true : undefined,
            page,
            pageSize: PAGE_SIZE,
          },
        },
      })
      if (error || !data) throw new Error(extractErrorMessage(error, 'Failed to load the license inventory'))
      return data
    },
  })

  const summary = summaryQuery.data
  const obligations = summary?.obligations ?? []
  const meanings = new Map(obligations.map((o) => [o.id, o.meaning]))
  const items = inventoryQuery.data?.items ?? []
  const totalCount = toNumber(inventoryQuery.data?.totalCount)
  const totalPages = Math.max(1, Math.ceil(totalCount / PAGE_SIZE))
  const noEvidenceAnywhere = summary !== undefined && toNumber(summary.packagesWithEvidence) === 0

  const filter = (apply: () => void) => {
    apply()
    setPage(1)
  }

  const toggle = (key: string) =>
    setExpanded((prev) => {
      const next = new Set(prev)
      if (next.has(key)) next.delete(key)
      else next.add(key)
      return next
    })

  const stats: Array<{ label: string; value: number; hint: string; tone?: 'red' | 'amber'; onClick?: () => void }> = summary
    ? [
        { label: 'Packages', value: toNumber(summary.packages), hint: 'Project-package pairs in scope. A package used by three projects counts three times.' },
        {
          label: 'With evidence',
          value: toNumber(summary.packagesWithEvidence),
          hint: 'Packages the Tromba CLI sent obligations, a license source or a curation decision for.',
        },
        {
          label: 'Curation conflicts',
          value: toNumber(summary.conflicts),
          hint: 'Two rules of equal priority disagreed, or the declared license differs from the rule. Needs a decision.',
          tone: toNumber(summary.conflicts) > 0 ? 'red' : undefined,
          onClick: () => filter(() => { setCuration('conflict'); setReviewOverdue(false) }),
        },
        {
          label: 'Reviews overdue',
          value: toNumber(summary.reviewOverdue),
          hint: "Curation rules whose review date has passed today. Checked against today's date, not the scan date.",
          tone: toNumber(summary.reviewOverdue) > 0 ? 'amber' : undefined,
          onClick: () => filter(() => { setReviewOverdue(true); setCuration('') }),
        },
        {
          label: 'Rules expired',
          value: toNumber(summary.expiryPassed),
          hint: 'Curation rules whose expiry date has passed. The CLI stops applying them at its next scan.',
        },
        { label: 'License text', value: toNumber(summary.withLicenseText), hint: 'Packages with an uploaded upstream LICENSE text.' },
        { label: 'NOTICE text', value: toNumber(summary.withNoticeText), hint: 'Packages with an uploaded upstream NOTICE text.' },
      ]
    : []

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader className="space-y-4">
          <div>
            <CardTitle>License Inventory &amp; Curation</CardTitle>
            <CardDescription>
              Compliance obligations, curation decisions and upstream license text that the Tromba CLI uploads with each default-branch
              scan. Read-only: it never changes a finding, score, SLA, alert or policy.
            </CardDescription>
          </div>

          {summaryQuery.isError && (
            <div className="rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive">
              {summaryQuery.error instanceof Error ? summaryQuery.error.message : 'Failed to load the license summary'}
            </div>
          )}

          {summary && (
            <div data-tour="licenses.inventory-summary" className="grid gap-2 sm:grid-cols-3 lg:grid-cols-7">
              {stats.map((s) => {
                const body = (
                  <>
                    <p className="text-[11px] text-muted-foreground">{s.label}</p>
                    <p
                      className={cn(
                        'text-xl font-semibold tabular-nums',
                        s.tone === 'red' && 'text-red-700',
                        s.tone === 'amber' && 'text-amber-700',
                      )}
                    >
                      {s.value.toLocaleString()}
                    </p>
                  </>
                )
                return s.onClick ? (
                  <button
                    key={s.label}
                    type="button"
                    title={s.hint}
                    onClick={s.onClick}
                    className="rounded-md border p-2 text-left transition-colors hover:bg-muted/50"
                  >
                    {body}
                  </button>
                ) : (
                  <div key={s.label} title={s.hint} className="rounded-md border p-2">
                    {body}
                  </div>
                )
              })}
            </div>
          )}

          {obligations.length > 0 && (
            <div data-tour="licenses.inventory-obligations" className="space-y-1">
              <p className="text-[11px] font-medium text-muted-foreground">Compliance obligations (packages)</p>
              <div className="flex flex-wrap gap-1.5">
                {obligations.map((o) => (
                  <button
                    key={o.id}
                    type="button"
                    title={o.meaning}
                    onClick={() => filter(() => setObligation(obligation === o.id ? '' : o.id))}
                    className={cn(
                      'rounded-md border px-2 py-1 text-xs transition-colors hover:bg-muted/50',
                      obligation === o.id && 'border-primary bg-muted',
                    )}
                  >
                    <span className="font-mono">{o.id}</span>{' '}
                    <span className="font-semibold tabular-nums">{toNumber(o.packages).toLocaleString()}</span>
                  </button>
                ))}
              </div>
            </div>
          )}

          {noEvidenceAnywhere && (
            <div className="rounded-md border border-amber-200 bg-amber-50 p-3 text-xs text-amber-900">
              No license evidence has been uploaded yet, so obligations and curation are empty. Packages and licenses below come from
              ordinary scans. Evidence appears once the Tromba CLI sends it with a scan.
            </div>
          )}

          <div data-tour="licenses.inventory-filters" className="grid gap-2 sm:grid-cols-2 lg:grid-cols-6">
            <form
              className="relative flex gap-2 sm:col-span-2"
              onSubmit={(e) => {
                e.preventDefault()
                filter(() => {
                  setSubmittedSearch(searchInput.trim())
                  setSubmittedLicense(licenseInput.trim())
                })
              }}
            >
              <div className="relative flex-1">
                <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
                <Input
                  value={searchInput}
                  onChange={(e) => setSearchInput(e.target.value)}
                  placeholder="Package or project…"
                  aria-label="Search by package or project"
                  className="pl-8"
                />
              </div>
              <Input
                value={licenseInput}
                onChange={(e) => setLicenseInput(e.target.value)}
                placeholder="License…"
                aria-label="Filter by license"
                className="w-32"
              />
              <Button type="submit" variant="secondary">
                Apply
              </Button>
            </form>

            <Select
              aria-label="Filter by project"
              value={projectId}
              onChange={(e) => filter(() => setProjectId(e.target.value))}
            >
              <option value="">All projects</option>
              {(projectsQuery.data ?? []).map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </Select>

            <Select
              aria-label="Filter by obligation"
              value={obligation}
              onChange={(e) => filter(() => setObligation(e.target.value))}
            >
              <option value="">Any obligation</option>
              {obligations.map((o) => (
                <option key={o.id} value={o.id}>
                  {o.id}
                </option>
              ))}
            </Select>

            <Select
              aria-label="Filter by curation"
              value={curation}
              onChange={(e) => filter(() => setCuration(e.target.value))}
            >
              {CURATION_FILTERS.map((c) => (
                <option key={c.value} value={c.value}>
                  {c.label}
                </option>
              ))}
            </Select>

            <label className="flex h-9 cursor-pointer items-center gap-2 rounded-md border border-input bg-background px-3 text-xs">
              <input
                type="checkbox"
                checked={reviewOverdue}
                onChange={(e) => filter(() => setReviewOverdue(e.target.checked))}
                className="h-4 w-4 rounded border-input"
              />
              <span className="font-medium">Review overdue</span>
            </label>
          </div>
        </CardHeader>

        <CardContent data-tour="licenses.inventory-table">
          {inventoryQuery.isPending ? (
            <p className="py-10 text-center text-sm text-muted-foreground">Loading license inventory…</p>
          ) : inventoryQuery.isError ? (
            <div className="rounded-md border border-destructive/30 bg-destructive/5 p-4 text-sm text-destructive">
              {inventoryQuery.error instanceof Error ? inventoryQuery.error.message : 'Failed to load the license inventory'}
            </div>
          ) : items.length === 0 ? (
            <p className="py-10 text-center text-sm text-muted-foreground">No packages match the current filters.</p>
          ) : (
            <>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead className="w-8" />
                    <TableHead>Package</TableHead>
                    <TableHead>Project</TableHead>
                    <TableHead>License</TableHead>
                    <TableHead>Obligations</TableHead>
                    <TableHead>Curation</TableHead>
                    <TableHead className="text-right">Text</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {items.map((item: LicenseInventoryItem) => {
                    const key = `${item.projectId}:${item.packageId}`
                    const open = expanded.has(key)
                    const detected = item.curation?.detectedLicense
                    return (
                      <Fragment key={key}>
                        <TableRow>
                          <TableCell className="w-8 px-2">
                            {item.curation && (
                              <Button
                                variant="ghost"
                                size="icon"
                                className="h-6 w-6"
                                aria-label={`${open ? 'Hide' : 'Show'} curation details for ${item.name}`}
                                aria-expanded={open}
                                onClick={() => toggle(key)}
                              >
                                {open ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
                              </Button>
                            )}
                          </TableCell>
                          <TableCell>
                            <p className="font-mono text-xs font-semibold">{item.name}</p>
                            <p className="text-[11px] text-muted-foreground">
                              {item.ecosystem} · {item.version}
                              {item.isTransitive ? ' · transitive' : ''}
                            </p>
                          </TableCell>
                          <TableCell>
                            <Badge variant="outline" className="font-mono">
                              {item.projectSlug}
                            </Badge>
                          </TableCell>
                          <TableCell className="text-xs">
                            <p className="font-medium">{item.license ?? 'UNKNOWN'}</p>
                            {detected && item.license && detected.toLowerCase() !== item.license.toLowerCase() && (
                              <p className="text-[11px] text-muted-foreground">detected {detected}</p>
                            )}
                            {item.licenseSource && (
                              <p className="text-[11px] text-muted-foreground">from {item.licenseSource}</p>
                            )}
                          </TableCell>
                          <TableCell>
                            {item.obligations.length === 0 ? (
                              <span className="text-xs text-muted-foreground">—</span>
                            ) : (
                              <div className="flex flex-wrap gap-1">
                                {item.obligations.map((o) => (
                                  <ObligationChip key={o} id={o} meaning={meanings.get(o)} />
                                ))}
                              </div>
                            )}
                          </TableCell>
                          <TableCell>
                            {item.curation ? (
                              <CurationChips curation={item.curation} />
                            ) : (
                              <span className="text-xs text-muted-foreground">—</span>
                            )}
                          </TableCell>
                          <TableCell className="text-right">
                            <div className="inline-flex gap-1">
                              {item.licenseTextSha256 && (
                                <Button
                                  variant="outline"
                                  size="sm"
                                  className="h-7 px-2 text-[11px]"
                                  onClick={() =>
                                    setTextTarget({ title: `${item.name} — license text`, sha256: item.licenseTextSha256! })
                                  }
                                >
                                  <FileText className="h-3 w-3" />
                                  License
                                </Button>
                              )}
                              {item.noticeTextSha256 && (
                                <Button
                                  variant="outline"
                                  size="sm"
                                  className="h-7 px-2 text-[11px]"
                                  onClick={() =>
                                    setTextTarget({ title: `${item.name} — NOTICE text`, sha256: item.noticeTextSha256! })
                                  }
                                >
                                  <FileText className="h-3 w-3" />
                                  Notice
                                </Button>
                              )}
                              {!item.licenseTextSha256 && !item.noticeTextSha256 && (
                                <span className="text-xs text-muted-foreground">—</span>
                              )}
                            </div>
                          </TableCell>
                        </TableRow>
                        {open && item.curation && (
                          <TableRow className="bg-muted/30 hover:bg-muted/30">
                            <TableCell />
                            <TableCell colSpan={6}>
                              <CurationDetails curation={item.curation} />
                            </TableCell>
                          </TableRow>
                        )}
                      </Fragment>
                    )
                  })}
                </TableBody>
              </Table>

              {totalPages > 1 && (
                <div className="mt-4 flex items-center justify-between border-t pt-4 text-xs text-muted-foreground">
                  <span>
                    Page {page} of {totalPages} ({totalCount.toLocaleString()} total)
                  </span>
                  <div className="flex gap-2">
                    <Button variant="outline" size="sm" disabled={page <= 1} onClick={() => setPage((p) => Math.max(1, p - 1))}>
                      Previous
                    </Button>
                    <Button variant="outline" size="sm" disabled={page >= totalPages} onClick={() => setPage((p) => p + 1)}>
                      Next
                    </Button>
                  </div>
                </div>
              )}
            </>
          )}
        </CardContent>
      </Card>

      <LicenseTextDialog target={textTarget} onClose={() => setTextTarget(null)} />
    </div>
  )
}
