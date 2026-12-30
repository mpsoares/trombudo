import { useEffect, useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Beaker, CheckCircle2, Play, Plus, XCircle } from 'lucide-react'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Textarea } from '@/components/ui/textarea'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { formatDateTime, toNumber } from '@/lib/format'
import {
  benchmarkDetailInterval,
  formatPercent,
  formatUsd,
  parseBenchmarkCasesJson,
  parseModelSpecs,
  STARTER_BENCHMARK_CASES,
} from './benchmark-utils'

type BenchmarkRunSummary = components['schemas']['BenchmarkRunSummary']

const SETS_KEY = ['ai-review-benchmarks', 'sets'] as const
const RUNS_KEY = ['ai-review-benchmarks', 'runs'] as const

function statusVariant(status: string): 'default' | 'secondary' | 'destructive' | 'outline' {
  switch (status) {
    case 'Approved':
    case 'Completed':
      return 'secondary'
    case 'Rejected':
    case 'Failed':
      return 'destructive'
    case 'Running':
    case 'Queued':
      return 'default'
    default:
      return 'outline'
  }
}

export function AiReviewBenchmarksTab() {
  const auth = useAuth()
  const queryClient = useQueryClient()

  const [showPropose, setShowPropose] = useState(false)
  const [setName, setSetName] = useState('')
  const [setDescription, setSetDescription] = useState('')
  const [casesText, setCasesText] = useState('')
  const [proposeError, setProposeError] = useState<string | null>(null)

  const [selectedSetId, setSelectedSetId] = useState('')
  const [capturePreviews, setCapturePreviews] = useState(false)
  const settings = useQuery({
    queryKey: ['ai-review-benchmarks', 'output-settings'],
    enabled: auth.isAdmin,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/admin/ai-review/settings')
      if (!data || error) throw new Error('Could not load AI output settings.')
      return { maxOutputTokens: data.maxOutputTokens, outputTokenParameter: data.outputTokenParameter }
    },
  })
  const [modelsText, setModelsText] = useState('')
  const [runError, setRunError] = useState<string | null>(null)
  const [expandedRunId, setExpandedRunId] = useState<string | null>(null)

  const setsQuery = useQuery({
    queryKey: SETS_KEY,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/ai-reviews/benchmarks/sets')
      if (error || !data) throw new Error(extractErrorMessage(error, 'Could not load evaluation sets.'))
      return data
    },
  })

  const runsQuery = useQuery({
    queryKey: RUNS_KEY,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/ai-reviews/benchmarks/runs')
      if (error || !data) throw new Error(extractErrorMessage(error, 'Could not load benchmark runs.'))
      return data
    },
    refetchInterval: (query) =>
      query.state.data?.some((r) => r.status === 'Queued' || r.status === 'Running') ? 4000 : false,
  })

  const proposeMutation = useMutation({
    mutationFn: async (body: components['schemas']['ProposeBenchmarkSetRequest']) => {
      const { data, error } = await apiClient.POST('/api/v1/ai-reviews/benchmarks/sets', { body })
      if (error || !data) throw new Error(extractErrorMessage(error, 'Could not propose evaluation set.'))
      return data
    },
    onSuccess: () => {
      setShowPropose(false)
      setSetName('')
      setSetDescription('')
      setCasesText('')
      setProposeError(null)
      void queryClient.invalidateQueries({ queryKey: SETS_KEY })
    },
    onError: (err) => setProposeError(err instanceof Error ? err.message : 'Proposal failed.'),
  })

  const decideMutation = useMutation({
    mutationFn: async ({ id, decision }: { id: string; decision: 'Approve' | 'Reject' }) => {
      const { data, error } = await apiClient.POST('/api/v1/ai-reviews/benchmarks/sets/{id}/decision', {
        params: { path: { id } },
        body: { decision },
      })
      if (error || !data) throw new Error(extractErrorMessage(error, 'Could not record decision.'))
      return data
    },
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: SETS_KEY }),
  })

  const startRunMutation = useMutation({
    mutationFn: async (body: components['schemas']['StartBenchmarkRunRequest']) => {
      const { data, error } = await apiClient.POST('/api/v1/ai-reviews/benchmarks/runs', { body })
      if (error || !data) throw new Error(extractErrorMessage(error, 'Could not start benchmark run.'))
      return data
    },
    onSuccess: (created) => {
      setRunError(null)
      setCapturePreviews(false)
      setExpandedRunId(created.id)
      void queryClient.invalidateQueries({ queryKey: RUNS_KEY })
    },
    onError: (err) => setRunError(err instanceof Error ? err.message : 'Could not start benchmark run.'),
  })

  const sets = setsQuery.data ?? []
  const approvedSets = sets.filter((s) => s.status === 'Approved')
  const runs = runsQuery.data ?? []
  const effectiveSetId = selectedSetId || approvedSets[0]?.id || ''

  function handlePropose(e: FormEvent) {
    e.preventDefault()
    setProposeError(null)
    try {
      const cases = parseBenchmarkCasesJson(casesText)
      proposeMutation.mutate({
        name: setName.trim(),
        description: setDescription.trim() || null,
        cases,
      })
    } catch (err) {
      setProposeError(err instanceof Error ? err.message : 'Invalid evaluation cases.')
    }
  }

  function handleStartRun(e: FormEvent) {
    e.preventDefault()
    setRunError(null)
    if (!effectiveSetId) {
      setRunError('Approve an evaluation set first.')
      return
    }
    try {
      if (!settings.data) throw new Error('AI output settings unavailable.')
      const models = parseModelSpecs(modelsText, settings.data)
      startRunMutation.mutate({ benchmarkSetId: effectiveSetId, models, capturePreviews })
    } catch (err) {
      setRunError(err instanceof Error ? err.message : 'Invalid model specification.')
    }
  }

  return (
    <section data-tour="ai-reviews.benchmarks" className="space-y-6">
      <Card>
        <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-3">
          <div>
            <CardTitle className="flex items-center gap-2 text-base">
              <Beaker className="h-4 w-4 text-primary" />
              Labeled Evaluation Sets
            </CardTitle>
            <CardDescription>
              Versioned, immutable test suites approved by AppSec before benchmarking. Retained PR snippets are never imported automatically.
            </CardDescription>
          </div>
          <Button variant="outline" size="sm" onClick={() => setShowPropose((v) => !v)}>
            <Plus className="mr-1 h-4 w-4" />
            {showPropose ? 'Close form' : 'Propose evaluation set'}
          </Button>
        </CardHeader>
        <CardContent className="space-y-4 text-sm">
          {showPropose && (
            <form onSubmit={handlePropose} className="space-y-3 rounded-md border bg-muted/30 p-4">
              <div className="grid gap-3 sm:grid-cols-2">
                <div>
                  <label htmlFor="benchSetName" className="mb-1 block text-xs font-medium">Set name</label>
                  <Input
                    id="benchSetName"
                    required
                    minLength={2}
                    maxLength={120}
                    placeholder="e.g. OWASP Core Suite"
                    value={setName}
                    onChange={(e) => setSetName(e.target.value)}
                  />
                </div>
                <div>
                  <label htmlFor="benchSetDesc" className="mb-1 block text-xs font-medium">Description (optional)</label>
                  <Input
                    id="benchSetDesc"
                    maxLength={1000}
                    placeholder="Synthetic positive and clean negative cases"
                    value={setDescription}
                    onChange={(e) => setSetDescription(e.target.value)}
                  />
                </div>
              </div>
              <div className="space-y-1">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <label htmlFor="benchCasesJson" className="text-xs font-medium">Labeled cases (JSON array)</label>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => {
                      if (!setName.trim()) setSetName('OWASP Starter Suite')
                      if (!setDescription.trim()) setSetDescription('Synthetic positive and clean negative cases for model comparison.')
                      setCasesText(JSON.stringify(STARTER_BENCHMARK_CASES, null, 2))
                      setProposeError(null)
                    }}
                  >
                    Load synthetic starter template
                  </Button>
                </div>
                <Textarea
                  id="benchCasesJson"
                  required
                  rows={10}
                  className="font-mono text-xs"
                  placeholder="Paste a JSON array of BenchmarkCase entries or load the synthetic starter template…"
                  value={casesText}
                  onChange={(e) => setCasesText(e.target.value)}
                />
                <p className="text-xs text-muted-foreground">
                  Keep secrets and real customer data out. Proposing an existing set name creates the next version once no pending version exists.
                </p>
              </div>
              {proposeError && <p role="alert" className="text-xs text-destructive">{proposeError}</p>}
              <div className="flex items-center gap-2">
                <Button type="submit" size="sm" disabled={proposeMutation.isPending}>
                  {proposeMutation.isPending ? 'Submitting…' : 'Submit proposal'}
                </Button>
              </div>
            </form>
          )}

          {setsQuery.isPending && <p role="status">Loading evaluation sets…</p>}
          {setsQuery.isError && <p role="alert" className="text-destructive">{setsQuery.error.message}</p>}
          {decideMutation.isError && (
            <p role="alert" className="text-destructive">
              {decideMutation.error instanceof Error ? decideMutation.error.message : 'Decision failed.'}
            </p>
          )}

          {!setsQuery.isPending && sets.length === 0 ? (
            <p className="text-muted-foreground">No evaluation sets yet. Propose a labeled set and have AppSec approve it to start benchmarking models.</p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Evaluation set</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Cases</TableHead>
                  <TableHead>Expected</TableHead>
                  <TableHead>Input SHA-256</TableHead>
                  <TableHead>Proposed / Decided</TableHead>
                  <TableHead className="text-right">Action</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {sets.map((set) => (
                  <TableRow key={set.id}>
                    <TableCell>
                      <div className="font-medium">{set.name} <span className="text-xs text-muted-foreground">v{set.version}</span></div>
                      {set.description && <p className="text-xs text-muted-foreground">{set.description}</p>}
                    </TableCell>
                    <TableCell>
                      <Badge variant={statusVariant(set.status)}>{set.status}</Badge>
                    </TableCell>
                    <TableCell className="tabular-nums">{set.caseCount}</TableCell>
                    <TableCell className="tabular-nums">{set.expectedFindingsCount}</TableCell>
                    <TableCell><code className="text-xs">{set.casesSha256.slice(0, 12)}</code></TableCell>
                    <TableCell className="text-xs text-muted-foreground">
                      <div>Proposed by {set.proposedBy} · {formatDateTime(set.proposedAt)}</div>
                      {set.decidedBy && <div>{set.status} by {set.decidedBy} · {formatDateTime(set.decidedAt)}</div>}
                    </TableCell>
                    <TableCell className="text-right">
                      {set.status === 'Pending' && auth.canDecideAppSec ? (
                        <div className="inline-flex gap-2">
                          <Button
                            size="sm"
                            variant="outline"
                            disabled={decideMutation.isPending}
                            onClick={() => decideMutation.mutate({ id: set.id, decision: 'Approve' })}
                          >
                            <CheckCircle2 className="mr-1 h-3.5 w-3.5" /> Approve
                          </Button>
                          <Button
                            size="sm"
                            variant="outline"
                            disabled={decideMutation.isPending}
                            onClick={() => decideMutation.mutate({ id: set.id, decision: 'Reject' })}
                          >
                            <XCircle className="mr-1 h-3.5 w-3.5" /> Reject
                          </Button>
                        </div>
                      ) : (
                        <span className="text-xs text-muted-foreground">—</span>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      {auth.isAdmin && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <Play className="h-4 w-4 text-primary" />
              Run Model Comparison
            </CardTitle>
            <CardDescription>
              Run 1–5 models against the exact same approved evaluation set using the configured global provider endpoint. Benchmark usage and scores are isolated from live PR reviews.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <form onSubmit={handleStartRun} className="space-y-3 text-sm">
              <div className="grid gap-3 md:grid-cols-2">
                <div>
                  <label htmlFor="benchRunSet" className="mb-1 block text-xs font-medium">Approved evaluation set</label>
                  <Select
                    id="benchRunSet"
                    value={effectiveSetId}
                    onChange={(e) => setSelectedSetId(e.target.value)}
                    disabled={approvedSets.length === 0}
                  >
                    {approvedSets.length === 0 ? (
                      <option value="">No approved evaluation sets</option>
                    ) : (
                      approvedSets.map((s) => (
                        <option key={s.id} value={s.id}>
                          {s.name} v{s.version} ({s.caseCount} cases)
                        </option>
                      ))
                    )}
                  </Select>
                </div>
                <div>
                  <label htmlFor="benchModels" className="mb-1 block text-xs font-medium">
                    Models (one per line; optional: <code>model, input$/1M, output$/1M</code>)
                  </label>
                  <Textarea
                    id="benchModels"
                    rows={3}
                    required
                    className="font-mono text-xs"
                    placeholder={'google/gemini-2.5-flash, 0.30, 2.50\nopenai/gpt-4.1-mini, 0.40, 1.60'}
                    value={modelsText}
                    onChange={(e) => setModelsText(e.target.value)}
                  />
                </div>
              </div>
              <p className="text-xs text-muted-foreground">
                {settings.data ? `Per model and case · ${settings.data.outputTokenParameter} = ${settings.data.maxOutputTokens}` :
                  settings.isError ? settings.error.message : 'Loading output limit…'}
              </p>
              <label className="flex items-start gap-2 text-sm">
                <input type="checkbox" className="mt-1" checked={capturePreviews} onChange={e => setCapturePreviews(e.target.checked)} />
                <span>Keep scrubbed response previews for this run (Admin only)
                  <span className="block text-xs text-muted-foreground">
                    May include evaluation code. Up to 16 KiB per response, in memory for up to 24 hours or until restart or purge.
                  </span>
                </span>
              </label>
              {runError && <p role="alert" className="text-xs text-destructive">{runError}</p>}
              <Button type="submit" size="sm" disabled={approvedSets.length === 0 || !settings.data || startRunMutation.isPending}>
                {startRunMutation.isPending ? 'Queueing…' : 'Start benchmark run'}
              </Button>
            </form>
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Benchmark Results</CardTitle>
          <CardDescription>
            Precision, recall, F1, latency, failure rate, and token cost per model — reported separately from live review traffic.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4 text-sm">
          {runsQuery.isPending && <p role="status">Loading benchmark runs…</p>}
          {runsQuery.isError && <p role="alert" className="text-destructive">{runsQuery.error.message}</p>}
          {!runsQuery.isPending && runs.length === 0 ? (
            <p className="text-muted-foreground">No benchmark runs yet.</p>
          ) : (
            runs.map((run) => (
              <BenchmarkRunCard
                key={run.id}
                run={run}
                expanded={expandedRunId === run.id}
                onToggle={() => setExpandedRunId((cur) => (cur === run.id ? null : run.id))}
              />
            ))
          )}
        </CardContent>
      </Card>
    </section>
  )
}

function BenchmarkRunCard({
  run,
  expanded,
  onToggle,
}: {
  run: BenchmarkRunSummary
  expanded: boolean
  onToggle: () => void
}) {
  const detailQuery = useQuery({
    queryKey: ['ai-review-benchmarks', 'run-detail', run.id],
    enabled: expanded,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/ai-reviews/benchmarks/runs/{runId}', {
        params: { path: { runId: run.id } },
      })
      if (error || !data) throw new Error(extractErrorMessage(error, 'Could not load benchmark cases.'))
      return data
    },
    refetchInterval: query => benchmarkDetailInterval(run.status, query.state.data?.run.status),
  })

  return (
    <div className="space-y-3 rounded-md border p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="space-y-0.5">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-medium">{run.setName} v{run.setVersion}</span>
            <Badge variant={statusVariant(run.status)}>{run.status}</Badge>
            <code className="text-xs text-muted-foreground">sha256:{run.casesSha256.slice(0, 12)}</code>
            <span className="text-xs text-muted-foreground">prompt {run.promptVersion}</span>
          </div>
          <p className="text-xs text-muted-foreground">
            Started by {run.createdBy} · {formatDateTime(run.createdAt)}
            {run.completedAt && ` · Completed ${formatDateTime(run.completedAt)}`}
            {run.errorMessage && ` · Error: ${run.errorMessage}`}
          </p>
        </div>
        <Button variant="outline" size="sm" onClick={onToggle}>
          {expanded ? 'Hide case breakdown' : 'Inspect cases'}
        </Button>
      </div>

      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Model</TableHead>
            <TableHead>Cases (OK/Total)</TableHead>
            <TableHead>Failure rate</TableHead>
            <TableHead>TP / FP / FN</TableHead>
            <TableHead>Precision</TableHead>
            <TableHead>Recall</TableHead>
            <TableHead>F1</TableHead>
            <TableHead>Latency (avg / p95)</TableHead>
            <TableHead>Tokens</TableHead>
            <TableHead>Est. cost</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {run.scores.map((s) => (
            <TableRow key={s.model}>
              <TableCell className="font-mono text-xs">{s.model}
                <div className="text-muted-foreground">Limit {run.models.find(m => m.model === s.model)?.maxOutputTokens}</div>
              </TableCell>
              <TableCell className="tabular-nums">
                {s.succeededCases}/{s.totalCases}
                {toNumber(s.failedCases) > 0 && (
                  <span className="ml-1 text-destructive">({s.failedCases} failed)</span>
                )}
              </TableCell>
              <TableCell className="tabular-nums">{toNumber(s.totalCases) > 0 ? formatPercent(s.failureRate) : '—'}</TableCell>
              <TableCell className="tabular-nums">{s.truePositives} / {s.falsePositives} / {s.falseNegatives}</TableCell>
              <TableCell className="tabular-nums">{formatPercent(s.precision)}</TableCell>
              <TableCell className="tabular-nums">{formatPercent(s.recall)}</TableCell>
              <TableCell className="tabular-nums">{formatPercent(s.f1Score)}</TableCell>
              <TableCell className="tabular-nums">{toNumber(s.avgLatencyMs)} ms / {toNumber(s.p95LatencyMs)} ms</TableCell>
              <TableCell className="tabular-nums">{toNumber(s.totalTokens).toLocaleString()}</TableCell>
              <TableCell className="tabular-nums">{formatUsd(s.estimatedCostUsd)}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>

      {expanded && (
        <div className="border-t pt-3">
          {detailQuery.isPending && <p role="status" className="text-xs">Loading case results…</p>}
          {detailQuery.isError && <p role="alert" className="text-xs text-destructive">{detailQuery.error.message}</p>}
          {detailQuery.data && (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Model</TableHead>
                  <TableHead>Case</TableHead>
                  <TableHead>Outcome</TableHead>
                  <TableHead>Expected / Predicted</TableHead>
                  <TableHead>TP / FP / FN</TableHead>
                  <TableHead>Latency</TableHead>
                  <TableHead>Tokens</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {detailQuery.data.results.map((r) => (
                  <TableRow key={`${r.model}:${r.caseId}`}>
                    <TableCell className="font-mono text-xs">{r.model}</TableCell>
                    <TableCell className="font-mono text-xs">{r.caseId}</TableCell>
                    <TableCell>
                      <Badge variant={r.outcome === 'Succeeded' ? 'secondary' : 'destructive'}>
                        {r.errorReason ? `${r.outcome} (${r.errorReason})` : r.outcome}
                      </Badge>
                    </TableCell>
                    <TableCell className="tabular-nums">{r.expectedCount} / {r.outcome === 'Succeeded' ? r.predictedCount : '—'}
                      <CaseDetails result={r} />
                    </TableCell>
                    <TableCell className="tabular-nums">
                      {r.outcome === 'Succeeded' ? `${r.truePositives} / ${r.falsePositives} / ${r.falseNegatives}` : '—'}
                    </TableCell>
                    <TableCell className="tabular-nums">{toNumber(r.latencyMs)} ms</TableCell>
                    <TableCell className="tabular-nums">{(toNumber(r.inputTokens) + toNumber(r.outputTokens)).toLocaleString()}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </div>
      )}
    </div>
  )
}

type CaseResult = components['schemas']['BenchmarkCaseResultDto']

const failureHints: Record<string, string> = {
  invalid_model_output: 'The provider response could not be read. Older runs have no further validation details.',
  invalid_json: 'The assistant message was not valid JSON.',
  invalid_findings_array: 'Expected a JSON object with a findings array.',
  missing_title_or_path: 'A finding lacked a title or file path.',
  invalid_line_range: 'A line range started below 1 or ended before its start.',
  invalid_line_number: 'A line number could not be read as an integer.',
  invalid_cwe_id: 'Expected a CWE identifier such as CWE-89 or a positive integer up to six digits.',
  invalid_finding_field: 'A finding had an unexpected field type.',
  output_truncated: 'The provider stopped at its output limit. Check the model limit and output tokens.',
  provider_timeout: 'The provider did not respond before the request timeout.',
}

function CaseDetails({ result }: { result: CaseResult }) {
  const { isAdmin } = useAuth()
  const [open, setOpen] = useState(false)
  const describe = (items: CaseResult['predicted']) => {
    if (!items) return result.outcome === 'Succeeded' ? 'Unavailable for this run' : 'Not scored'
    if (!items.length) return 'None'
    return items.map(x => `${x.filePath} L${x.startLine}–${x.endLine} · ${x.category} · ${x.cweId ?? 'No CWE'}`).join('\n')
  }
  return (
    <details className="mt-1 text-xs" onToggle={e => setOpen(e.currentTarget.open)}>
      <summary className="cursor-pointer text-primary">Case details</summary>
      <div className="mt-2 max-w-md space-y-2 whitespace-pre-wrap break-words">
        {result.errorReason && <p>{failureHints[result.errorReason] ?? result.errorReason}</p>}
        <p><strong>Expected</strong><br />{describe(result.expected)}</p>
        <p><strong>Predicted</strong><br />{describe(result.predicted)}</p>
        <p>Output tokens used · {result.outputTokens}</p>
        {isAdmin && open && (result.previewExpiresAt
          ? <ResponsePreview id={result.id} expiresAt={result.previewExpiresAt} />
          : <p>No response preview available.</p>)}
      </div>
    </details>
  )
}

function ResponsePreview({ id, expiresAt }: { id: string; expiresAt: string }) {
  const [show, setShow] = useState(false)
  const [expired, setExpired] = useState(Date.parse(expiresAt) <= Date.now())
  useEffect(() => {
    const timer = setTimeout(() => setExpired(true), Math.max(0, Date.parse(expiresAt) - Date.now()))
    return () => clearTimeout(timer)
  }, [expiresAt])
  if (expired) return <p>Response preview expired.</p>
  return (
    <>
      <Button size="sm" variant="outline" onClick={() => setShow(!show)}>
        {show ? 'Hide' : 'View'} scrubbed response
      </Button>
      {show && <PreviewContent id={id} />}
    </>
  )
}

function PreviewContent({ id }: { id: string }) {
  const preview = useQuery({
    queryKey: ['benchmark-preview', id],
    retry: false,
    gcTime: 0,
    queryFn: async ({ signal }) => {
      const { data, error } = await apiClient.GET('/api/v1/ai-reviews/benchmarks/results/{id}/preview', {
        params: { path: { id } }, signal, cache: 'no-store',
      })
      if (error || !data) throw new Error('Response preview unavailable.')
      return data
    },
  })
  if (preview.isError) return <p>Response preview unavailable or expired.</p>
  if (!preview.data) return <p>Loading response…</p>
  return (
    <>
      <p>Expires {formatDateTime(preview.data.expiresAt)}{preview.data.truncated && ' · Preview shortened'}</p>
      <pre className="max-h-72 overflow-auto whitespace-pre-wrap break-all rounded bg-muted p-2">{preview.data.text}</pre>
    </>
  )
}
