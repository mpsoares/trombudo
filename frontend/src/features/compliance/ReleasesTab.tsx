import { useState } from 'react'
import { useMutation, useQueries, useQuery } from '@tanstack/react-query'
import { Download, Plus } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Textarea } from '@/components/ui/textarea'
import { Field } from '@/features/licenses/package-approval-ui'
import { apiClient, downloadAuthenticatedReport } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { dateInputValue, formatDateOnly, formatDateTime, toNumber } from '@/lib/format'
import { Link, useUrlParam } from '@/lib/router'
import { addYears, checkText, isHiddenByDefault, isPartialRefusal, problemMessage, type CreatedRelease, type Product, type ProjectDetail, type Release } from './cra'
import { ErrorText, FormButtons, Loading, unwrap, useProducts, useRefreshCompliance } from './compliance-ui'

const packageCount = (count: number | string) => `${toNumber(count)} ${toNumber(count) === 1 ? 'package' : 'packages'}`

export function ReleasesTab() {
  const { isAdmin } = useAuth()
  const products = useProducts()
  const [productId, setProductId] = useUrlParam('product')
  const [creating, setCreating] = useState(false)
  const [withdrawing, setWithdrawing] = useState<Release | null>(null)
  const [viewing, setViewing] = useState<Release | null>(null)
  const [created, setCreated] = useState<CreatedRelease | null>(null)
  const product = products.data?.find((p) => p.id === productId) ?? products.data?.[0]
  const releases = useQuery({
    queryKey: ['releases', product?.id],
    enabled: product !== undefined,
    queryFn: () => unwrap(apiClient.GET('/api/v1/products/{id}/releases', { params: { path: { id: product!.id } } })),
  })
  const download = useMutation({
    mutationFn: ({ release, projectId }: { release: Release; projectId: string }) =>
      downloadAuthenticatedReport(`/api/v1/releases/${release.id}/sbom/${projectId}`, `${release.version}-sbom.json`),
  })
  const downloadVex = useMutation({
    mutationFn: ({ release, format }: { release: Release; format: string }) =>
      downloadAuthenticatedReport(`/api/v1/releases/${release.id}/vex?format=${format}`, `${release.version}-vex.json`),
  })
  const hasProjects = product !== undefined && product.projects.length > 0

  return (
    <Card data-tour="compliance.releases">
      <CardHeader className="flex flex-col gap-3 space-y-0 sm:flex-row sm:items-start sm:justify-between">
        <div className="space-y-1.5">
          <CardTitle className="text-base">Releases</CardTitle>
          <CardDescription>
            What each version you sold contained, and until when you support it. A release never changes and is kept for at least ten years.
            The portal keeps checking what it contains for new vulnerabilities.
            {!isAdmin && ' An Admin creates releases.'}
          </CardDescription>
        </div>
        {isAdmin && product && (
          <Button className="shrink-0" disabled={!hasProjects} title={hasProjects ? undefined : 'Add projects to the product first.'} onClick={() => setCreating(true)}>
            <Plus className="h-4 w-4" /> Create release
          </Button>
        )}
      </CardHeader>
      <CardContent className="space-y-4">
        {products.isPending ? <Loading /> : products.isError ? <ErrorText error={products.error} /> : !product ? (
          <p className="py-10 text-center text-sm text-muted-foreground">
            A release belongs to a product, and there is none yet. An Admin adds them under{' '}
            <Link to="/compliance?tab=products" className="text-primary hover:underline">Products</Link>.
          </p>
        ) : (
          <>
            <div className="max-w-sm">
              <Field id="release-product" label="Product">
                <Select id="release-product" value={product.id} onChange={(e) => { setProductId(e.target.value); setCreated(null) }}>
                  {products.data.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
                </Select>
              </Field>
            </div>
            {created && (
              <div role="status" className="space-y-1 rounded-md border border-emerald-200 bg-emerald-50 p-3 text-sm text-emerald-900">
                <p>Release {created.release.version} was created.</p>
                {created.warnings.map((warning) => <p key={warning} className="text-xs [overflow-wrap:anywhere]">{warning}</p>)}
              </div>
            )}
            <ErrorText error={download.error ?? downloadVex.error} />
            {releases.isPending ? <Loading /> : releases.isError ? <ErrorText error={releases.error} /> : releases.data.length === 0 ? (
              <p className="py-10 text-center text-sm text-muted-foreground">
                No release of {product.name} yet.{' '}
                {hasProjects ? 'Create one for each version that customers still use. For an older one, upload its SBOM.' : 'Add its projects under Products first.'}
              </p>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Version</TableHead>
                    <TableHead>Released</TableHead>
                    <TableHead>Supported until</TableHead>
                    <TableHead>Vulnerabilities</TableHead>
                    <TableHead>Contents</TableHead>
                    {isAdmin && <TableHead className="text-right">Actions</TableHead>}
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {releases.data.map((release) => (
                    <TableRow key={release.id} className="align-top">
                      <TableCell className="max-w-xs text-sm [overflow-wrap:anywhere]">
                        <p className={release.withdrawnAt ? 'font-medium line-through' : 'font-medium'}>{release.version}</p>
                        {release.isSubstantialModification && <p className="text-xs text-muted-foreground">Substantial modification</p>}
                        {release.withdrawnAt && (
                          <p className="text-xs text-destructive">Withdrawn {formatDateTime(release.withdrawnAt)}: {release.withdrawnReason}</p>
                        )}
                      </TableCell>
                      <TableCell className="text-sm">{formatDateOnly(release.releasedOn)}</TableCell>
                      <TableCell className="max-w-xs text-sm [overflow-wrap:anywhere]">
                        {formatDateOnly(release.supportEndsOn)}
                        {release.supportReason && <p className="text-xs text-muted-foreground">{release.supportReason}</p>}
                        <p className="text-xs text-muted-foreground">Kept until {formatDateOnly(release.keptUntil)}</p>
                      </TableCell>
                      <TableCell className="space-y-1 text-sm">
                        <p>{checkText(release)}</p>
                        {!release.withdrawnAt && toNumber(release.exploited) > 0 && <Badge variant="destructive">{toNumber(release.exploited)} known to be exploited</Badge>}
                        {release.checkedAt && (
                          <>
                            <p className="text-xs text-muted-foreground">Checked {formatDateTime(release.checkedAt)}</p>
                            <Button type="button" variant="outline" size="sm" aria-label={`Show the vulnerabilities of ${release.version}`} onClick={() => setViewing(release)}>Show</Button>
                          </>
                        )}
                      </TableCell>
                      <TableCell className="space-y-2 text-sm [overflow-wrap:anywhere]">
                        <Select aria-label={`Download the VEX of ${release.version}`} title="What is known now about the vulnerabilities in this release"
                          className="h-8 w-auto text-xs" value="" disabled={downloadVex.isPending}
                          onChange={(e) => downloadVex.mutate({ release, format: e.target.value })}>
                          <option value="" disabled>Download VEX</option>
                          <option value="cdx-vex">CycloneDX VEX</option>
                          <option value="openvex">OpenVEX</option>
                        </Select>
                        {release.projects.map((project) => (
                          <div key={project.projectId}>
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="font-medium">{project.name}</span>
                              {project.isPartial && <Badge variant="outline" className="border-amber-200 bg-amber-50 text-amber-800">Has gaps</Badge>}
                              <Button type="button" variant="outline" size="sm" aria-label={`Download the SBOM of ${project.name} in ${release.version}`}
                                disabled={download.isPending} onClick={() => download.mutate({ release, projectId: project.projectId })}>
                                <Download className="h-3.5 w-3.5" /> SBOM
                              </Button>
                            </div>
                            <p className="text-xs text-muted-foreground">
                              {packageCount(project.packages)}, from {project.scanId ? (project.commitSha ? `the scan of ${project.commitSha.slice(0, 12)}` : 'a scan without a commit') : `the file ${project.uploadFileName ?? 'without a name'}`}
                            </p>
                            <p className="font-mono text-xs text-muted-foreground" title={project.sbomSha256}>SHA-256 {project.sbomSha256.slice(0, 16)}…</p>
                          </div>
                        ))}
                      </TableCell>
                      {isAdmin && (
                        <TableCell className="text-right">
                          {!release.withdrawnAt && (
                            <Button type="button" variant="outline" size="sm" aria-label={`Withdraw ${release.version}`} onClick={() => setWithdrawing(release)}>Withdraw</Button>
                          )}
                        </TableCell>
                      )}
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </>
        )}
      </CardContent>
      {creating && product && <CreateReleaseDialog product={product} onCreated={setCreated} onClose={() => setCreating(false)} />}
      {viewing && <FindingsDialog release={viewing} onClose={() => setViewing(null)} />}
      {withdrawing && <WithdrawDialog release={withdrawing} onClose={() => setWithdrawing(null)} />}
    </Card>
  )
}

function CreateReleaseDialog({ product, onCreated, onClose }: { product: Product; onCreated: (created: CreatedRelease) => void; onClose: () => void }) {
  const refresh = useRefreshCompliance()
  const [form, setForm] = useState({ version: '', releasedOn: dateInputValue(), supportEndsOn: null as string | null, supportReason: '', isSubstantialModification: false })
  const [uploads, setUploads] = useState<Record<string, File | null>>({})
  const [acceptPartial, setAcceptPartial] = useState(false)
  // The portal finds gaps in a file only when it reads it, and then names those of every project.
  const [gapsNamed, setGapsNamed] = useState(false)
  // Five years from the release, until somebody types another date.
  const supportEndsOn = form.supportEndsOn ?? addYears(form.releasedOn, 5)
  // Whoever accepted gaps did not accept those of another file or scan.
  const setSource = (change: (current: typeof uploads) => typeof uploads) => {
    setUploads(change)
    setAcceptPartial(false)
    setGapsNamed(false)
  }
  const set = (change: Partial<typeof form>) => setForm((current) => ({ ...current, ...change }))
  const details = useQueries({
    queries: product.projects.map((p) => ({
      queryKey: ['projects', p.id, 'release'],
      queryFn: () => unwrap(apiClient.GET('/api/v1/projects/{id}', { params: { path: { id: p.id } } })),
    })),
  })
  const projects = product.projects.map((p, i) => ({ ...p, query: details[i]!, assessment: details[i]!.data?.assessment, isUpload: p.id in uploads }))
  const isShort = supportEndsOn !== '' && form.releasedOn !== '' && supportEndsOn < addYears(form.releasedOn, 5)
  const hasGaps = projects.some((p) => p.isUpload) ? gapsNamed : projects.some((p) => p.assessment?.incomplete && p.assessment.status !== 'Failed')
  const save = useMutation({
    mutationFn: async () => {
      const body = new FormData()
      body.append('release', JSON.stringify({
        ...form,
        supportEndsOn,
        supportReason: isShort ? form.supportReason : null,
        acceptPartial: hasGaps && acceptPartial,
        projects: projects.map((p) => ({ projectId: p.id, scanId: p.isUpload ? null : p.assessment?.scanId })),
      }))
      for (const [id, file] of Object.entries(uploads)) if (file) body.append(id, file, file.name)
      const { data, error } = await apiClient.POST('/api/v1/products/{id}/releases', {
        params: { path: { id: product.id } },
        // The generated type describes the form as an object. The client sends FormData as it is.
        body: body as unknown as { release: string },
      })
      if (data) return data
      setAcceptPartial(false)
      if (isPartialRefusal(error)) setGapsNamed(true)
      throw new Error(problemMessage(error))
    },
    onSuccess: (created) => {
      refresh()
      onCreated(created)
      onClose()
    },
    // The scan may have changed. Show the one that a second try would take.
    onError: () => details.forEach((d) => void d.refetch()),
  })
  const isReady = projects.every((p) => p.isUpload ? uploads[p.id] : p.assessment?.scanId && p.assessment.status !== 'Failed')

  return (
    <Dialog open onClose={onClose} title={`Create a release of ${product.name}`} className="max-w-2xl"
      description="It keeps what this version contains. It cannot be changed or deleted afterwards, only withdrawn.">
      <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); save.mutate() }}>
        <Field id="release-version" label="Version *">
          <Input id="release-version" required maxLength={100} value={form.version} onChange={(e) => set({ version: e.target.value })} />
        </Field>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field id="release-date" label="Released on *">
            <Input id="release-date" type="date" required value={form.releasedOn} onChange={(e) => set({ releasedOn: e.target.value })} />
          </Field>
          <Field id="release-support" label="Supported until *" hint="The Act expects five years, or less if the product is used for a shorter time.">
            <Input id="release-support" type="date" required min={form.releasedOn} value={supportEndsOn} onChange={(e) => set({ supportEndsOn: e.target.value })} />
          </Field>
        </div>
        {isShort && (
          <Field id="release-reason" label="Why is the support shorter than five years? *">
            <Textarea id="release-reason" required maxLength={2000} value={form.supportReason} onChange={(e) => set({ supportReason: e.target.value })} />
          </Field>
        )}
        <label className="flex items-start gap-2 text-sm">
          <input type="checkbox" className="mt-1" checked={form.isSubstantialModification} onChange={(e) => set({ isSubstantialModification: e.target.checked })} />
          This version is a substantial modification. Ask your legal team when unsure.
        </label>
        <fieldset className="space-y-3">
          <legend className="text-sm font-medium">What it contains</legend>
          {projects.map((p) => (
            <div key={p.id} className="space-y-2 rounded-md border p-3 text-sm [overflow-wrap:anywhere]">
              <p className="font-medium">{p.name}</p>
              <label className="flex items-start gap-2">
                <input type="radio" className="mt-1" name={`source-${p.id}`} checked={!p.isUpload}
                  onChange={() => setSource(({ [p.id]: _, ...rest }) => rest)} />
                <span>The latest scan <ScanNote project={p} /></span>
              </label>
              <label className="flex items-start gap-2">
                <input type="radio" className="mt-1" name={`source-${p.id}`} checked={p.isUpload}
                  onChange={() => setSource((current) => ({ ...current, [p.id]: null }))} />
                <span>An SBOM file, for an older version or another branch</span>
              </label>
              {p.isUpload && (
                <Input type="file" required accept=".json,application/json" aria-label={`SBOM of ${p.name}`}
                  onChange={(e) => { const file = e.target.files?.[0] ?? null; setSource((current) => ({ ...current, [p.id]: file })) }} />
              )}
            </div>
          ))}
          <p className="text-xs text-muted-foreground">CycloneDX or SPDX as JSON. The file changes nothing in the project, and vulnerabilities in it are left out.</p>
        </fieldset>
        {hasGaps && (
          <label className="flex items-start gap-2 rounded-md border border-amber-200 bg-amber-50 p-3 text-sm text-amber-900">
            <input type="checkbox" className="mt-1" checked={acceptPartial} onChange={(e) => setAcceptPartial(e.target.checked)} />
            Create it although the list of packages has gaps. The release says so permanently.
          </label>
        )}
        <ErrorText error={save.error} />
        <FormButtons onClose={onClose} pending={save.isPending} disabled={!isReady}>Create release</FormButtons>
      </form>
    </Dialog>
  )
}

function FindingsDialog({ release, onClose }: { release: Release; onClose: () => void }) {
  const [showAll, setShowAll] = useState(false)
  const query = useQuery({
    queryKey: ['release-findings', release.id],
    queryFn: () => unwrap(apiClient.GET('/api/v1/releases/{id}/findings', { params: { path: { id: release.id } } })),
  })
  const hidden = query.data?.filter(isHiddenByDefault).length ?? 0
  const shown = query.data?.filter((f) => showAll || !isHiddenByDefault(f)) ?? []
  return (
    <Dialog open onClose={onClose} title={`Vulnerabilities in release ${release.version}`} className="max-w-3xl"
      description={`As of ${formatDateTime(release.checkedAt)}. A release cannot be fixed. Fix the vulnerability in a new version, and tell your customers to update.`}>
      {hidden > 0 && (
        <label className="mb-3 flex items-center gap-2 text-sm">
          <input type="checkbox" checked={showAll} onChange={(e) => setShowAll(e.target.checked)} />
          Show dev and test packages too ({hidden} {hidden === 1 ? 'entry' : 'entries'})
        </label>
      )}
      {query.isPending ? <Loading /> : query.isError ? <ErrorText error={query.error} /> : shown.length === 0 ? (
        <p className="py-6 text-center text-sm text-muted-foreground">
          {hidden > 0 ? 'The portal knows of no vulnerability in the packages that the product runs with.' : 'The portal knows of no vulnerability in it.'}
        </p>
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Vulnerability</TableHead>
              <TableHead>Package</TableHead>
              <TableHead>Severity</TableHead>
              <TableHead>Fixed in</TableHead>
              <TableHead>First seen</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {shown.map((f) => (
              <TableRow key={`${f.ecosystem}:${f.packageName}:${f.packageVersion}:${f.advisoryId}`} className="align-top">
                <TableCell className="space-y-1">
                  <p className="font-mono text-xs font-semibold">{f.advisoryId}</p>
                  {f.isKev && <Badge variant="destructive">Known to be exploited</Badge>}
                  {!f.isCurrent && <p className="text-xs text-muted-foreground">Not found any more by the last check</p>}
                </TableCell>
                <TableCell className="text-sm [overflow-wrap:anywhere]">
                  {f.packageName} {f.packageVersion}
                  <p className="text-xs text-muted-foreground">{f.projects.join(', ')}</p>
                  {f.isDevOnly && <Badge variant="outline">Dev or test</Badge>}
                </TableCell>
                <TableCell className="text-sm">{f.severity}</TableCell>
                <TableCell className="text-sm [overflow-wrap:anywhere]">{f.fixedVersion ?? 'Not known'}</TableCell>
                <TableCell className="whitespace-nowrap text-xs text-muted-foreground">{formatDateTime(f.firstSeenAt)}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
    </Dialog>
  )
}

function ScanNote({ project: { query, assessment } }: { project: { query: { error: Error | null; data?: ProjectDetail }; assessment?: ProjectDetail['assessment'] } }) {
  if (query.error) return <span className="text-destructive">could not be loaded. {query.error.message}</span>
  if (!query.data || !assessment) return <span className="text-muted-foreground">is loading…</span>
  if (!assessment.scanId) return <span className="text-destructive">does not exist. Scan the project, or upload a file.</span>
  if (assessment.status === 'Failed') return <span className="text-destructive">failed. Scan the project again, or upload a file.</span>
  return (
    <span className="text-muted-foreground">
      of {formatDateTime(assessment.assessedAt)}, {packageCount(query.data.dependencyCount)}
      {assessment.sourceRevision && `, commit ${assessment.sourceRevision.slice(0, 12)}`}
      {assessment.incomplete && <span className="text-amber-800">. It did not cover everything</span>}
    </span>
  )
}

function WithdrawDialog({ release, onClose }: { release: Release; onClose: () => void }) {
  const refresh = useRefreshCompliance()
  const [reason, setReason] = useState('')
  const save = useMutation({
    mutationFn: () => unwrap(apiClient.POST('/api/v1/releases/{id}/withdraw', { params: { path: { id: release.id } }, body: { reason } })),
    onSuccess: () => {
      refresh()
      onClose()
    },
  })
  return (
    <Dialog open onClose={onClose} title={`Withdraw release ${release.version}`}
      description="For a release that was created by mistake. It stays in the list, marked as withdrawn, and this cannot be undone. A new release needs another version.">
      <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); save.mutate() }}>
        <Field id="withdraw-reason" label="Reason *">
          <Textarea id="withdraw-reason" required maxLength={2000} value={reason} onChange={(e) => setReason(e.target.value)} />
        </Field>
        <ErrorText error={save.error} />
        <FormButtons onClose={onClose} pending={save.isPending}>Withdraw</FormButtons>
      </form>
    </Dialog>
  )
}
