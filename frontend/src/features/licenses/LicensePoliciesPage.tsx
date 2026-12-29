import { usePageRecovery } from './use-page-recovery'
import { ProjectLookupError, ProjectOptions, projectUnavailable, useProjectOptions } from '@/lib/use-project-options'
import { ReferenceLinks } from '@/components/ReferenceLinks'
import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { PolicyPreviewDialog, type PolicyDraft } from './PolicyPreviewDialog'
import { Plus, Search, Trash2 } from 'lucide-react'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { formatDateTime, licenseDecisionBadgeClass, toNumber } from '@/lib/format'

type LicenseDecision = components['schemas']['LicenseDecision']

const PAGE_SIZE = 25

export function LicensePoliciesPage() {
  const auth = useAuth()

  const [decisionFilter, setDecisionFilter] = useState<LicenseDecision | ''>('')
  const [globalOnly, setGlobalOnly] = useState(false)
  const [searchInput, setSearchInput] = useState('')
  const [submittedSearch, setSubmittedSearch] = useState('')
  const [page, setPage] = useState(1)

  const [createOpen, setCreateOpen] = useState(false)
  const [newSpdxId, setNewSpdxId] = useState('')
  const [newProjectId, setNewProjectId] = useState('')
  const [newDecision, setNewDecision] = useState<LicenseDecision | ''>('')
  const [formError, setFormError] = useState<string | null>(null)
  const [draft, setDraft] = useState<PolicyDraft | null>(null)

  const policiesQuery = useQuery({
    queryKey: [
      'license-policies',
      { decisionFilter, globalOnly, search: submittedSearch, page, pageSize: PAGE_SIZE },
    ],
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/license-policies', {
        params: {
          query: {
            decision: decisionFilter || undefined,
            globalOnly: globalOnly ? true : undefined,
            search: submittedSearch || undefined,
            page,
            pageSize: PAGE_SIZE,
          },
        },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load license policies'))
      }
      return data
    },
  })

  const projectsQuery = useProjectOptions(createOpen)

  const missingProject = projectUnavailable(projectsQuery, newProjectId)
  const recovering = usePageRecovery(page, setPage, PAGE_SIZE, policiesQuery.data?.totalCount)
  const items = policiesQuery.data?.items ?? []
  const totalCount = toNumber(policiesQuery.data?.totalCount)
  const totalPages = Math.max(1, Math.ceil(totalCount / PAGE_SIZE))

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader data-tour="licenses.policy-filters" className="space-y-4">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <CardTitle>License Policies</CardTitle>
              <CardDescription>
                Preview how global and project rules affect current dependencies before saving.
                {!auth.canDecideLicenses && ' (Read-only — only a License Auditor, Auditor or Admin can edit.)'}
              </CardDescription>
            </div>
            {auth.canDecideLicenses && (
              <Button
                onClick={() => {
                  setFormError(null)
                  setCreateOpen(true)
                }}
              >
                <Plus className="h-4 w-4" />
                Add License Policy
              </Button>
            )}
          </div>

          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-5">
            <form
              className="relative flex gap-2 sm:col-span-2"
              onSubmit={(e) => {
                e.preventDefault()
                setSubmittedSearch(searchInput.trim())
                setPage(1)
              }}
            >
              <div className="relative flex-1">
                <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
                <Input
                  value={searchInput}
                  onChange={(e) => setSearchInput(e.target.value)}
                  placeholder="Filter by SPDX ID (e.g., MIT, GPL)…"
                  className="pl-8"
                />
              </div>
              <Button type="submit" variant="secondary">
                Search
              </Button>
            </form>

            <Select
              aria-label="Filter by decision"
              value={decisionFilter}
              onChange={(e) => {
                setDecisionFilter(e.target.value as LicenseDecision | '')
                setPage(1)
              }}
            >
              <option value="">All decisions</option>
              <option value="Approved">Approved</option>
              <option value="ReviewRequired">ReviewRequired</option>
              <option value="Denied">Denied</option>
            </Select>

            <label className="flex h-9 cursor-pointer items-center gap-2 rounded-md border border-input bg-background px-3 text-xs">
              <input
                type="checkbox"
                checked={globalOnly}
                onChange={(e) => {
                  setGlobalOnly(e.target.checked)
                  setPage(1)
                }}
                className="h-4 w-4 rounded border-input"
              />
              <span className="font-medium">Global policies only</span>
            </label>
          </div>
        </CardHeader>

        <CardContent data-tour="licenses.policy-table">
          {policiesQuery.isPending || recovering ? (
            <p className="py-10 text-center text-sm text-muted-foreground">
              Loading license policies…
            </p>
          ) : policiesQuery.isError ? (
            <div className="rounded-md border border-destructive/30 bg-destructive/5 p-4 text-sm text-destructive">
              {policiesQuery.error instanceof Error
                ? policiesQuery.error.message
                : 'Failed to load license policies'}
            </div>
          ) : items.length === 0 ? (
            <p className="py-10 text-center text-sm text-muted-foreground">
              No license policies configured yet.
            </p>
          ) : (
            <>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>SPDX ID</TableHead>
                    <TableHead>Scope</TableHead>
                    <TableHead>Decision</TableHead>
                    <TableHead>Reason</TableHead>
                    <TableHead>Updated By</TableHead>
                    <TableHead>Updated At</TableHead>
                    {auth.canDecideLicenses && <TableHead className="text-right">Actions</TableHead>}
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {items.map((policy) => (
                    <TableRow key={policy.id}>
                      <TableCell className="font-mono text-sm font-semibold">
                        <ReferenceLinks id={policy.spdxId} license />
                      </TableCell>
                      <TableCell>
                        {policy.projectSlug ? (
                          <Badge variant="outline" className="font-mono">
                            {policy.projectSlug}
                          </Badge>
                        ) : (
                          <Badge variant="secondary">Global</Badge>
                        )}
                      </TableCell>
                      <TableCell>
                        {auth.canDecideLicenses ? (
                          <Select
                            aria-label={`Decision for ${policy.spdxId}`}
                            value={policy.decision}
                            onChange={(e) =>
                              setDraft({
                                scope: policy.projectSlug ?? 'Global',
                                request: {
                                  policyId: policy.id, spdxId: policy.spdxId, projectId: policy.projectId,
                                  decision: e.target.value as LicenseDecision, remove: false,
                                },
                              })
                            }
                            className="h-8 w-40 text-xs"
                          >
                            <option value="Approved">Approved</option>
                            <option value="ReviewRequired">ReviewRequired</option>
                            <option value="Denied">Denied</option>
                          </Select>
                        ) : (
                          <Badge
                            variant="outline"
                            className={licenseDecisionBadgeClass(policy.decision)}
                          >
                            {policy.decision}
                          </Badge>
                        )}
                      </TableCell>
                      <TableCell className="max-w-xs whitespace-normal break-words text-xs">
                        {policy.reason ? (
                          <span className="text-foreground">{policy.reason}</span>
                        ) : (
                          <span className="italic text-muted-foreground">Not recorded</span>
                        )}
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground">
                        {policy.updatedBy}
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground">
                        {formatDateTime(policy.updatedAt)}
                      </TableCell>
                      {auth.canDecideLicenses && (
                        <TableCell className="text-right">
                          <Button
                            variant="ghost"
                            size="icon"
                            aria-label={`Delete ${policy.spdxId} policy`}
                            onClick={() => setDraft({
                              scope: policy.projectSlug ?? 'Global',
                              request: {
                                policyId: policy.id, spdxId: policy.spdxId, projectId: policy.projectId,
                                decision: null, remove: true,
                              },
                            })}
                          >
                            <Trash2 className="h-4 w-4 text-destructive" />
                          </Button>
                        </TableCell>
                      )}
                    </TableRow>
                  ))}
                </TableBody>
              </Table>

              {totalPages > 1 && (
                <div className="mt-4 flex items-center justify-between border-t pt-4 text-xs text-muted-foreground">
                  <span>
                    Page {page} of {totalPages} ({totalCount} total)
                  </span>
                  <div className="flex gap-2">
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={page <= 1}
                      onClick={() => setPage((p) => Math.max(1, p - 1))}
                    >
                      Previous
                    </Button>
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={page >= totalPages}
                      onClick={() => setPage((p) => p + 1)}
                    >
                      Next
                    </Button>
                  </div>
                </div>
              )}
            </>
          )}
        </CardContent>
      </Card>

      {auth.canDecideLicenses && draft && (
        <PolicyPreviewDialog
          draft={draft}
          onClose={() => setDraft(null)}
          onSaved={() => {
            setDraft(null)
            setCreateOpen(false)
            setNewSpdxId('')
            setNewProjectId('')
            setNewDecision('')
          }}
        />
      )}
      <Dialog
        open={auth.canDecideLicenses && createOpen && !draft}
        onClose={() => setCreateOpen(false)}
        title="Add License Policy"
        description="Define how Tromba evaluates a specific SPDX license globally or for one project."
      >
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault()
            if (missingProject) return
            if (!newSpdxId.trim()) {
              setFormError('SPDX ID is required.')
              return
            }
            if (!newDecision) {
              setFormError('Choose a decision.')
              return
            }
            setFormError(null)
            setDraft({
              scope: projectsQuery.data?.find(p => p.id === newProjectId)?.slug ?? (newProjectId || 'Global'),
              request: {
                spdxId: newSpdxId.trim(), projectId: newProjectId || null, decision: newDecision, remove: false,
              },
            })
          }}
        >
          <div className="space-y-1.5">
            <label htmlFor="spdx-id" className="text-sm font-medium">
              SPDX License ID *
            </label>
            <Input
              id="spdx-id"
              maxLength={100}
              required
              value={newSpdxId}
              onChange={(e) => setNewSpdxId(e.target.value)}
              placeholder="e.g., MIT, Apache-2.0, GPL-3.0-only"
            />
          </div>

          <div className="space-y-1.5">
            <label htmlFor="policy-scope" className="text-sm font-medium">
              Scope
            </label>
            <Select
              id="policy-scope"
              value={newProjectId}
              onChange={(e) => setNewProjectId(e.target.value)}
            >
              <option value="">Global (all projects)</option>
              <ProjectOptions query={projectsQuery} selected={newProjectId} />
            </Select>
            <ProjectLookupError query={projectsQuery} />
          </div>

          <div className="space-y-1.5">
            <label htmlFor="policy-decision" className="text-sm font-medium">
              Decision *
            </label>
            <Select
              id="policy-decision"
              required
              value={newDecision}
              onChange={(e) => setNewDecision(e.target.value as LicenseDecision)}
            >
              <option value="" disabled>
                Choose a decision
              </option>
              <option value="Approved">Approved</option>
              <option value="ReviewRequired">ReviewRequired</option>
              <option value="Denied">Denied</option>
            </Select>
          </div>

          {formError && (
            <div className="rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive">
              {formError}
            </div>
          )}

          <div className="flex justify-end gap-2 pt-2">
            <Button type="button" variant="outline" onClick={() => setCreateOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" disabled={missingProject}>Preview impact</Button>
          </div>
        </form>
      </Dialog>
    </div>
  )
}
