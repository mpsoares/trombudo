import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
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
  const queryClient = useQueryClient()

  const [decisionFilter, setDecisionFilter] = useState<LicenseDecision | ''>('')
  const [globalOnly, setGlobalOnly] = useState(false)
  const [searchInput, setSearchInput] = useState('')
  const [submittedSearch, setSubmittedSearch] = useState('')
  const [page, setPage] = useState(1)

  const [createOpen, setCreateOpen] = useState(false)
  const [newSpdxId, setNewSpdxId] = useState('')
  const [newProjectId, setNewProjectId] = useState('')
  const [newDecision, setNewDecision] = useState<LicenseDecision>('Approved')
  const [formError, setFormError] = useState<string | null>(null)
  const [actionError, setActionError] = useState<string | null>(null)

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

  const projectsQuery = useQuery({
    queryKey: ['projects', 'selector'],
    enabled: createOpen,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/projects', {
        params: { query: { page: 1, pageSize: 200 } },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load projects'))
      }
      return data.items
    },
  })

  const createMutation = useMutation({
    mutationFn: async () => {
      const { data, error } = await apiClient.POST('/api/v1/license-policies', {
        body: {
          spdxId: newSpdxId.trim(),
          projectId: newProjectId || null,
          decision: newDecision,
        },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to create license policy'))
      }
      return data
    },
    onSuccess: () => {
      setCreateOpen(false)
      setNewSpdxId('')
      setNewProjectId('')
      setNewDecision('Approved')
      setFormError(null)
      void queryClient.invalidateQueries({ queryKey: ['license-policies'] })
      void queryClient.invalidateQueries({ queryKey: ['audit-logs'] })
    },
    onError: (err) => {
      setFormError(err instanceof Error ? err.message : 'Failed to create license policy')
    },
  })

  const updateMutation = useMutation({
    mutationFn: async ({ id, decision }: { id: string; decision: LicenseDecision }) => {
      const { data, error } = await apiClient.PUT('/api/v1/license-policies/{id}', {
        params: { path: { id } },
        body: { decision },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to update license policy'))
      }
      return data
    },
    onSuccess: () => {
      setActionError(null)
      void queryClient.invalidateQueries({ queryKey: ['license-policies'] })
      void queryClient.invalidateQueries({ queryKey: ['audit-logs'] })
    },
    onError: (err) => {
      setActionError(err instanceof Error ? err.message : 'Failed to update license policy')
    },
  })

  const deleteMutation = useMutation({
    mutationFn: async (id: string) => {
      const { error } = await apiClient.DELETE('/api/v1/license-policies/{id}', {
        params: { path: { id } },
      })
      if (error) {
        throw new Error(extractErrorMessage(error, 'Failed to delete license policy'))
      }
    },
    onSuccess: () => {
      setActionError(null)
      void queryClient.invalidateQueries({ queryKey: ['license-policies'] })
      void queryClient.invalidateQueries({ queryKey: ['audit-logs'] })
    },
    onError: (err) => {
      setActionError(err instanceof Error ? err.message : 'Failed to delete license policy')
    },
  })

  const items = policiesQuery.data?.items ?? []
  const totalCount = toNumber(policiesQuery.data?.totalCount)
  const totalPages = Math.max(1, Math.ceil(totalCount / PAGE_SIZE))

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader className="space-y-4">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <CardTitle>License Policies</CardTitle>
              <CardDescription>
                Manage global and project-specific SPDX license decisions synced by Tromba CLI.
                {!auth.isAuditor && ' (Read-only — switch to Auditor or Admin to edit.)'}
              </CardDescription>
            </div>
            {auth.isAuditor && (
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
                Filter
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

          {actionError && (
            <div className="rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive">
              {actionError}
            </div>
          )}
        </CardHeader>

        <CardContent>
          {policiesQuery.isPending ? (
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
                    <TableHead>Updated By</TableHead>
                    <TableHead>Updated At</TableHead>
                    {auth.isAuditor && <TableHead className="text-right">Actions</TableHead>}
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {items.map((policy) => (
                    <TableRow key={policy.id}>
                      <TableCell className="font-mono text-sm font-semibold">
                        {policy.spdxId}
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
                        {auth.isAuditor ? (
                          <Select
                            aria-label={`Decision for ${policy.spdxId}`}
                            value={policy.decision}
                            disabled={updateMutation.isPending}
                            onChange={(e) =>
                              updateMutation.mutate({
                                id: policy.id,
                                decision: e.target.value as LicenseDecision,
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
                      <TableCell className="text-xs text-muted-foreground">
                        {policy.updatedBy}
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground">
                        {formatDateTime(policy.updatedAt)}
                      </TableCell>
                      {auth.isAuditor && (
                        <TableCell className="text-right">
                          <Button
                            variant="ghost"
                            size="icon"
                            aria-label={`Delete ${policy.spdxId} policy`}
                            disabled={deleteMutation.isPending}
                            onClick={() => {
                              if (
                                window.confirm(
                                  `Delete license policy "${policy.spdxId}" (${policy.projectSlug ?? 'Global'})?`,
                                )
                              ) {
                                deleteMutation.mutate(policy.id)
                              }
                            }}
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

      <Dialog
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        title="Add License Policy"
        description="Define how Tromba evaluates a specific SPDX license globally or for one project."
      >
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault()
            if (!newSpdxId.trim()) {
              setFormError('SPDX ID is required.')
              return
            }
            setFormError(null)
            createMutation.mutate()
          }}
        >
          <div className="space-y-1.5">
            <label htmlFor="spdx-id" className="text-sm font-medium">
              SPDX License ID *
            </label>
            <Input
              id="spdx-id"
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
              {(projectsQuery.data ?? []).map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name} ({p.slug})
                </option>
              ))}
            </Select>
          </div>

          <div className="space-y-1.5">
            <label htmlFor="policy-decision" className="text-sm font-medium">
              Decision *
            </label>
            <Select
              id="policy-decision"
              value={newDecision}
              onChange={(e) => setNewDecision(e.target.value as LicenseDecision)}
            >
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
            <Button type="submit" disabled={createMutation.isPending}>
              {createMutation.isPending ? 'Saving…' : 'Create Policy'}
            </Button>
          </div>
        </form>
      </Dialog>
    </div>
  )
}
