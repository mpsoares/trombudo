import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Clock, Download, ExternalLink, RefreshCw, Settings } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import {
  apiClient,
  downloadAuthenticatedReport,
  extractErrorMessage,
  openAuthenticatedHtmlReport,
} from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { formatDateTime, toNumber } from '@/lib/format'
import { historyRefreshInterval, retentionValue } from './workspace'

const PAGE_SIZE = 20

function artifactStatusBadgeClass(status: string): string {
  switch (status) {
    case 'Completed':
      return 'border-emerald-200 bg-emerald-50 text-emerald-700'
    case 'Running':
      return 'border-sky-200 bg-sky-50 text-sky-700'
    case 'Pending':
      return 'border-amber-200 bg-amber-50 text-amber-700'
    case 'Failed':
      return 'border-red-200 bg-red-50 text-red-700'
    default:
      return 'border-border bg-muted text-muted-foreground'
  }
}

function formatBytes(bytes: number | string | null | undefined): string {
  if (bytes === null || bytes === undefined) return '—'
  const n = toNumber(bytes)
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`
  return `${(n / (1024 * 1024)).toFixed(2)} MB`
}

export function ReportsHistoryTab() {
  const auth = useAuth()
  const queryClient = useQueryClient()

  const [reportType, setReportType] = useState('')
  const [status, setStatus] = useState('')
  const [page, setPage] = useState(1)
  const [busyId, setBusyId] = useState<string | null>(null)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  const [retentionDraft, setRetentionDraft] = useState<string | null>(null)
  const [settingsFeedback, setSettingsFeedback] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null)

  const artifactsQuery = useQuery({
    queryKey: ['reports', 'artifacts', reportType, status, page],
    staleTime: 0,
    refetchOnWindowFocus: true,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/reports/artifacts', {
        params: {
          query: {
            reportType: reportType || undefined,
            status: status || undefined,
            page,
            pageSize: PAGE_SIZE,
          },
        },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load report history'))
      }
      return data
    },
    refetchInterval: (query) => historyRefreshInterval(query.state.data?.items ?? []),
  })

  const settingsQuery = useQuery({
    queryKey: ['reports', 'settings'],
    enabled: auth.isAdmin,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/reports/settings')
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load report retention settings'))
      }
      return data
    },
  })

  const retentionText = retentionDraft ?? String(settingsQuery.data?.retentionDays ?? '')
  const days = retentionValue(retentionText)
  const settingsReady = settingsQuery.isSuccess && !settingsQuery.isFetching

  const saveSettings = useMutation({
    mutationFn: async (retentionDays: number) => {
      const { data, error } = await apiClient.PUT('/api/v1/reports/settings', {
        body: { retentionDays },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to update retention settings'))
      }
      return data
    },
    onSuccess: (saved) => {
      setSettingsFeedback({
        kind: 'ok',
        text: `Report retention updated to ${toNumber(saved.retentionDays)} days.`,
      })
      queryClient.setQueryData(['reports', 'settings'], saved)
      setRetentionDraft(null)
    },
    onError: (err: Error) => {
      setSettingsFeedback({ kind: 'err', text: err.message })
    },
  })

  const items = artifactsQuery.data?.items ?? []
  const totalCount = toNumber(artifactsQuery.data?.totalCount)
  const totalPages = Math.max(1, Math.ceil(totalCount / PAGE_SIZE))
  const pageMissing = artifactsQuery.isSuccess && !artifactsQuery.isFetching && page > totalPages
  useEffect(() => {
    if (pageMissing) setPage(totalPages)
  }, [pageMissing, totalPages])

  async function handleDownload(id: string, fileName: string) {
    setBusyId(id)
    setErrorMsg(null)
    try {
      await downloadAuthenticatedReport(`/api/v1/reports/artifacts/${id}/download`, fileName)
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Download failed')
    } finally {
      setBusyId(null)
    }
  }

  async function handlePreviewHtml(id: string) {
    setBusyId(id)
    setErrorMsg(null)
    try {
      await openAuthenticatedHtmlReport(`/api/v1/reports/artifacts/${id}/download?inline=true`)
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Preview failed')
    } finally {
      setBusyId(null)
    }
  }

  return (
    <div className="space-y-6">
      <Card data-tour="reports.history">
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <CardTitle className="flex items-center gap-2 text-base">
              <Clock className="h-4 w-4 text-primary" />
              History &amp; Generated Snapshots
            </CardTitle>
            <CardDescription>
              Asynchronous PDF, HTML, and multi-project report artifacts generated by{' '}
              <code className="font-mono">ReportGenerator</code>.
              {!auth.isAnyAuditor && ' Dev users see single-project Technical and SBOM artifacts.'}
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Select
              aria-label="Filter artifacts by report type"
              value={reportType}
              onChange={(e) => {
                setReportType(e.target.value)
                setPage(1)
              }}
              className="h-8 w-44 text-xs"
            >
              <option value="">All report types</option>
              {auth.isAnyAuditor && <option value="executive">Executive Summary</option>}
              <option value="technical">Technical &amp; Vulnerabilities</option>
              {auth.canDecideLicenses && <option value="license-compliance">License &amp; Compliance</option>}
              <option value="sbom">SBOM &amp; Interop</option>
            </Select>

            <Select
              aria-label="Filter artifacts by status"
              value={status}
              onChange={(e) => {
                setStatus(e.target.value)
                setPage(1)
              }}
              className="h-8 w-36 text-xs"
            >
              <option value="">All statuses</option>
              <option value="Pending">Pending</option>
              <option value="Running">Running</option>
              <option value="Completed">Completed</option>
              <option value="Failed">Failed</option>
              <option value="Expired">Expired</option>
            </Select>

            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={() => void queryClient.invalidateQueries({ queryKey: ['reports', 'artifacts'] })}
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Refresh
            </Button>
          </div>
        </CardHeader>

        <CardContent className="space-y-3">
          {errorMsg && (
            <div role="alert" className="rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive">
              {errorMsg}
            </div>
          )}
          {artifactsQuery.isError && (
            <div role="alert" className="rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive">
              {artifactsQuery.error instanceof Error ? artifactsQuery.error.message : 'Failed to load artifacts'}
            </div>
          )}

          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Report</TableHead>
                <TableHead>Format</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Revision / Assessment</TableHead>
                <TableHead>Requested By</TableHead>
                <TableHead>Size</TableHead>
                <TableHead>Created / Expires</TableHead>
                <TableHead className="text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {(artifactsQuery.isPending || pageMissing) && (
                <TableRow>
                  <TableCell colSpan={8} className="text-muted-foreground">
                    Loading report history…
                  </TableCell>
                </TableRow>
              )}
              {artifactsQuery.isSuccess && !pageMissing && items.length === 0 && (
                <TableRow>
                  <TableCell colSpan={8} className="text-muted-foreground">
                    {status || reportType ? 'No reports match these filters.' : 'No generated report artifacts yet. Queue a PDF or snapshot from any tab above.'}
                  </TableCell>
                </TableRow>
              )}
              {items.map((art) => (
                <TableRow key={art.id}>
                  <TableCell>
                    <div className="text-xs font-medium">{art.title}</div>
                    <div className="font-mono text-[11px] text-muted-foreground">{art.reportType}</div>
                    {art.errorMessage && (
                      <div className="mt-0.5 text-[11px] text-destructive">Error: {art.errorMessage}</div>
                    )}
                  </TableCell>
                  <TableCell>
                    <Badge variant="secondary" className="font-mono text-[11px] uppercase">
                      {art.format === 'interactive-html' ? 'INTERACTIVE HTML' : art.format}
                    </Badge>
                  </TableCell>
                  <TableCell>
                    <Badge variant="outline" className={artifactStatusBadgeClass(art.status)}>
                      {art.status}
                    </Badge>
                  </TableCell>
                  <TableCell className="text-xs text-muted-foreground">
                    {art.sourceRevision ? (
                      <div className="font-mono text-[11px]">{art.sourceRevision.slice(0, 12)}</div>
                    ) : (
                      <span>—</span>
                    )}
                    {art.assessmentId && (
                      <div className="font-mono text-[10px] text-muted-foreground/80">
                        {art.assessmentId.slice(0, 16)}
                      </div>
                    )}
                  </TableCell>
                  <TableCell className="text-xs text-muted-foreground">{art.requestedBy}</TableCell>
                  <TableCell className="font-mono text-xs text-muted-foreground">
                    {formatBytes(art.fileSizeBytes)}
                  </TableCell>
                  <TableCell className="text-xs text-muted-foreground">
                    <div>{formatDateTime(art.createdAtUtc)}</div>
                    <div className="text-[11px]">Exp: {formatDateTime(art.expiresAtUtc)}</div>
                  </TableCell>
                  <TableCell className="text-right">
                    {art.status === 'Completed' && (
                      <div className="inline-flex items-center gap-1.5">
                        {(art.format === 'html' || art.format === 'interactive-html') && (
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            disabled={busyId === art.id}
                            onClick={() => void handlePreviewHtml(art.id)}
                          >
                            <ExternalLink className="h-3.5 w-3.5" />
                            Preview
                          </Button>
                        )}
                        <Button
                          type="button"
                          size="sm"
                          disabled={busyId === art.id}
                          onClick={() => void handleDownload(art.id, art.fileName ?? `report-${art.id}.${art.format}`)}
                        >
                          <Download className="h-3.5 w-3.5" />
                          Download
                        </Button>
                      </div>
                    )}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>

          {(totalPages > 1 || page > 1) && !pageMissing && !artifactsQuery.isPending && (
            <div className="flex items-center justify-between border-t pt-3 text-xs text-muted-foreground">
              <span>
                Page {page}{artifactsQuery.data && ` of ${totalPages} (${totalCount} total)`}
              </span>
              <div className="flex gap-2">
                <Button
                  size="sm"
                  variant="outline"
                  disabled={page <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                >
                  Previous
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={page >= totalPages}
                  onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                >
                  Next
                </Button>
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      {auth.isAdmin && (
        <Card data-tour="reports.retention">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <Settings className="h-4 w-4 text-primary" />
              Artifact Retention Policy (Admin)
            </CardTitle>
            <CardDescription>
              Configure how many days generated report artifacts are kept before{' '}
              <code className="font-mono">ReportCleanup</code> removes expired files from storage.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="flex flex-wrap items-end gap-3">
              <div className="space-y-1">
                <label htmlFor="report-retention-days" className="text-xs font-medium text-muted-foreground">
                  Retention TTL (1–365 days)
                </label>
                <Input
                  id="report-retention-days"
                  type="number"
                  min={1}
                  max={365}
                  value={retentionText}
                  disabled={!settingsReady || saveSettings.isPending}
                  aria-invalid={retentionDraft !== null && days === null}
                  onChange={(e) => {
                    setRetentionDraft(e.target.value)
                    setSettingsFeedback(null)
                  }}
                  className="w-36"
                />
              </div>
              <Button
                type="button"
                size="sm"
                disabled={!settingsReady || saveSettings.isPending || days === null || days === Number(settingsQuery.data?.retentionDays)}
                onClick={() => days !== null && saveSettings.mutate(days)}
              >
                {saveSettings.isPending ? 'Saving…' : 'Save Retention TTL'}
              </Button>
              {settingsQuery.data?.updatedAtUtc && (
                <span className="text-xs text-muted-foreground">
                  Updated {formatDateTime(settingsQuery.data.updatedAtUtc)} by {settingsQuery.data.updatedBy}
                </span>
              )}
            </div>
            {settingsQuery.isError && (
              <div role="alert" className="flex items-center gap-2 text-sm text-destructive">
                Could not load retention settings. {settingsQuery.error.message}
                <Button size="sm" variant="outline" onClick={() => void settingsQuery.refetch()}>Retry settings</Button>
              </div>
            )}
            {retentionDraft !== null && days === null && (
              <p role="alert" className="text-sm text-destructive">Enter a whole number from 1 to 365.</p>
            )}
            {settingsFeedback && (
              <div
                role={settingsFeedback.kind === 'err' ? 'alert' : 'status'}
                className={
                  settingsFeedback.kind === 'ok'
                    ? 'rounded-md border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-800'
                    : 'rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive'
                }
              >
                {settingsFeedback.text}
              </div>
            )}
          </CardContent>
        </Card>
      )}
    </div>
  )
}
