import { TicketLink } from './TicketLink'
import { useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { ArrowUpRight, RadioTower, Search } from 'lucide-react'
import type { components } from '@/api/schema'
import { ReferenceLinks } from '@/components/ReferenceLinks'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { VendorBadge } from '@/features/projects/VendorBadge'
import { apiClient, downloadAuthenticatedPostReport, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { tierBadgeClass, tierLabel, toNumber } from '@/lib/format'
import { Link, useRouter } from '@/lib/router'

type Preview = components['schemas']['IncidentPreview']
type Project = components['schemas']['IncidentProject']
type Finding = components['schemas']['IncidentFinding']
type Origin = components['schemas']['ProjectOrigin']

interface Scope {
  query: string
  origin: Origin | ''
  vendor: string
  releases: boolean
}

function warRoomUrl({ query, origin, vendor, releases }: Scope): string {
  const params = new URLSearchParams({ q: query })
  if (origin) params.set('origin', origin)
  if (vendor) params.set('vendor', vendor)
  if (releases) params.set('releases', 'true')
  return `/war-room?${params}`
}

export function WarRoomPage() {
  const { search } = useRouter()
  const params = new URLSearchParams(search)
  const origin = params.get('origin')
  const scope: Scope = {
    query: params.get('q')?.trim() ?? '',
    origin: origin === 'FirstParty' || origin === 'ThirdParty' ? origin : '',
    vendor: params.get('vendor')?.trim() ?? '',
    releases: params.get('releases') === 'true',
  }
  return <IncidentSearch key={warRoomUrl(scope)} scope={scope} />
}

function IncidentSearch({ scope }: { scope: Scope }) {
  const { query } = scope
  const { navigate } = useRouter()
  const { isAdmin, canDecideAppSec } = useAuth()
  const [input, setInput] = useState(query)
  const [origin, setOrigin] = useState(scope.origin)
  const [vendor, setVendor] = useState(scope.vendor)
  const [releases, setReleases] = useState(scope.releases)
  const filter = { origin: scope.origin || null, vendor: scope.vendor || null }
  // A link from a colleague can ask for more than this user may see.
  const includeReleases = scope.releases && canDecideAppSec
  const [review, setReview] = useState<Preview | null>(null)
  const preview = useQuery({
    queryKey: ['incident', query, filter, includeReleases],
    enabled: !!query,
    staleTime: 0,
    retry: false,
    queryFn: async ({ signal }) => {
      const { data, error } = await apiClient.POST('/api/v1/incidents/preview', {
        body: { query, ...filter, includeReleases },
        signal,
      })
      if (!data) throw new Error(extractErrorMessage(error, 'Could not load incident impact.'))
      return data
    },
  })

  const respond = useMutation({
    mutationFn: async (confirmed: Preview) => {
      const { data, error } = await apiClient.POST('/api/v1/incidents/respond', {
        body: { query: confirmed.query, previewId: confirmed.previewId, ...filter, includeReleases: false },
      })
      if (!data) throw new Error(extractErrorMessage(error, 'Unable to queue the response. Refresh to check status.'))
      return data
    },
    onSettled: () => {
      setReview(null)
      void preview.refetch()
    },
  })

  const download = useMutation({
    mutationFn: (format: string) =>
      downloadAuthenticatedPostReport('/api/v1/incidents/export', { query, format, ...filter }, `impact.${format === 'openvex' ? 'openvex.json' : format}`),
  })

  const impact = preview.data
  const packages = impact?.projects.flatMap(p => p.packages) ?? []
  const tickets = toNumber(impact?.ticketsToQueue)
  const alerts = toNumber(impact?.alertsToQueue)
  const draft: Scope = { query: input.trim(), origin, vendor: vendor.trim(), releases }
  const modified = warRoomUrl(scope) !== warRoomUrl(draft)
  const groups = new Map<string, Project[]>()
  for (const project of impact?.projects ?? []) {
    const key = project.tier + '/' + (project.ownerTeam || 'Unassigned')
    const group = groups.get(key) ?? []
    group.push(project)
    groups.set(key, group)
  }

  return (
    <div className="space-y-5 [overflow-wrap:anywhere]">
      <Card data-tour="war-room.search">
        <CardHeader>
          <CardTitle>Check exposure across active projects</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <form className="flex flex-wrap gap-2" onSubmit={event => {
            event.preventDefault()
            if (!input.trim()) return
            respond.reset()
            if (modified) navigate(warRoomUrl(draft))
            else void preview.refetch()
          }}>
            <Input required maxLength={240} className="min-w-48 flex-1 font-mono"
              aria-label="Advisory or package range" placeholder="CVE, GHSA, purl or package@version-range"
              value={input} onChange={event => setInput(event.target.value)} />
            <Button type="submit" disabled={!input.trim() || preview.isFetching || respond.isPending}>
              <Search />{preview.isFetching ? 'Checking…' : query && !modified ? 'Refresh impact' : 'Check impact'}
            </Button>
            <div className="flex w-full flex-wrap items-center gap-2 text-sm">
              <Select aria-label="Filter by origin" className="w-48" value={origin} onChange={event => setOrigin(event.target.value as Origin | '')}>
                <option value="">Any origin</option>
                <option value="FirstParty">First party</option>
                <option value="ThirdParty">Third party (vendor)</option>
              </Select>
              <Input aria-label="Filter by vendor" className="w-48" maxLength={200} placeholder="Vendor…"
                value={vendor} onChange={event => setVendor(event.target.value)} />
              {canDecideAppSec && (
                <label className="flex cursor-pointer items-center gap-2">
                  <input type="checkbox" className="h-4 w-4 rounded border-input" checked={releases}
                    onChange={event => setReleases(event.target.checked)} />
                  Include CRA releases
                </label>
              )}
            </div>
          </form>
          <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
            Try
            {['CVE-2021-44228', 'lodash@<4.17.21', 'nuget:Newtonsoft.Json@[10.0,13.0.1)', 'npm:@scope/name@>=1.0 <2.0',
              'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1'].map(example => (
              <button key={example} type="button" className="rounded border px-2 py-1 font-mono hover:bg-muted"
                onClick={() => setInput(example)}>{example}</button>
            ))}
          </div>
          <p className="text-xs text-muted-foreground">
            Advisory searches combine current findings with OSV and GitHub package data.
            Package searches stay local. Use @* for every version or an exact version such as @1.2.3.
          </p>
        </CardContent>
      </Card>
      {preview.isError && <p role="alert" className="text-sm text-destructive">{preview.error.message}</p>}
      {respond.isError && <p role="alert" className="text-sm text-destructive">{respond.error.message}</p>}
      {respond.data && <p role="status" className="rounded-md border bg-muted p-3 text-sm">
        Queued {respond.data.ticketsQueued} work items and {respond.data.alertsQueued} Teams alerts.
        Refresh impact to check delivery.
      </p>}
      {impact && !preview.isError && (
        <>
          <div data-tour="war-room.advisory" className="space-y-2">
            <h2 className="font-mono text-lg font-semibold"><ReferenceLinks id={impact.query} /></h2>
            {impact.aliases.map(alias => <div key={alias} className="font-mono text-xs"><ReferenceLinks id={alias} /></div>)}
            <div className="flex flex-wrap items-center gap-2 text-xs">
              Export impact
              {[['csv', 'CSV'], ['json', 'JSON'], ['openvex', 'OpenVEX']].map(([format, label]) => (
                <Button key={format} type="button" size="sm" variant="outline" disabled={download.isPending || modified}
                  onClick={() => download.mutate(format!)}>{label}</Button>
              ))}
            </div>
            {download.isError && <p role="alert" className="text-sm text-destructive">{download.error.message}</p>}
            {impact.warnings.map(text => <p role="status" key={text} className="rounded border border-amber-400/60 bg-amber-50 p-3 text-sm text-amber-950">{text}</p>)}
          </div>
          <Card data-tour="war-room.totals">
            <CardContent className="grid grid-cols-2 gap-4 pt-5 md:grid-cols-4">
              {[
                ['Projects', impact.projects.length],
                ['Tier 1 projects', impact.projects.filter(p => p.tier === 'Tier1').length],
                ['Direct uses', packages.filter(p => !p.isTransitive).length],
                ['Transitive uses', packages.filter(p => p.isTransitive).length],
              ].map(([label, total]) => (
                <div key={label}>
                  <p className="text-2xl font-semibold tabular-nums">{total}</p>
                  <p className="text-sm text-muted-foreground">{label}</p>
                </div>
              ))}
            </CardContent>
          </Card>
          {!packages.length ? (
            <p className="py-6 text-center text-sm text-muted-foreground">No matches in the current inventory. Check scan freshness and the version range.</p>
          ) : (
            <div data-tour="war-room.response" className="flex flex-wrap items-center justify-between gap-3 text-sm">
              <div className="max-w-2xl space-y-1">
                <p className="font-semibold">{tickets} work items · {alerts} Teams alerts ready</p>
                <p className="text-xs text-muted-foreground">
                  {impact.query.includes('@') || impact.query.startsWith('pkg:')
                    ? 'Package matches are investigations. Existing advisory tickets are shown for context and stay separate.'
                    : 'Inventory matches need verification. Suppressed-only matches are excluded from response actions.'}
                </p>
                {isAdmin && impact.projects.some(p => [p.teamsStatus, p.ticketStatus].includes('Not configured')) &&
                  <Link to="/integrations" className="text-xs text-primary underline">Configure missing integrations</Link>}
              </div>
              {isAdmin ? (
                <Button disabled={modified || preview.isFetching || respond.isPending || tickets + alerts === 0}
                  onClick={() => setReview(impact)}><RadioTower /> Review response</Button>
              ) : <Badge variant="outline">Only admins can send a response</Badge>}
            </div>
          )}
          {impact.affectedReleases && (
            <Card data-tour="war-room.releases">
              <CardHeader><CardTitle className="text-base">Affected releases ({impact.affectedReleases.length})</CardTitle></CardHeader>
              <CardContent className="divide-y text-sm">
                {impact.affectedReleases.length === 0 && <p className="text-muted-foreground">No release contains an affected package.</p>}
                {impact.affectedReleases.map(r => (
                  <div key={[r.releaseId, r.projectSlug, r.ecosystem, r.packageName, r.packageVersion].join('|')} className="flex flex-wrap items-center justify-between gap-2 py-2">
                    <span className="flex flex-wrap items-center gap-2">
                      <strong>{r.productName} {r.releaseVersion}</strong>
                      {r.isWithdrawn && <Badge variant="outline">Withdrawn</Badge>}
                      <span className="text-muted-foreground">{r.projectSlug}</span>
                    </span>
                    <span className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-xs">{r.ecosystem}:{r.packageName}@{r.packageVersion}</span>
                      {r.isDevOnly && <Badge variant="outline">Development only</Badge>}
                    </span>
                  </div>
                ))}
              </CardContent>
            </Card>
          )}
          {[...groups].map(([key, projects]) => (
            <section data-tour="war-room.projects" key={key} className="space-y-2">
              <h3 className="flex flex-wrap items-center gap-2 text-sm font-semibold">
                <Badge variant="outline" className={tierBadgeClass(projects[0]!.tier)}>{tierLabel(projects[0]!.tier)}</Badge>
                {projects[0]!.ownerTeam || 'Unassigned'}
              </h3>
              {projects.map(project => <ProjectImpact key={project.projectId} project={project} />)}
            </section>
          ))}
        </>
      )}
      {isAdmin && review && (
        <Dialog open title="Confirm emergency response" onClose={() => { if (!respond.isPending) setReview(null) }}
          description={review.query} className="max-h-[90dvh] overflow-y-auto">
          <div className="space-y-4 text-sm">
            <p>Queue {review.ticketsToQueue} work items and {review.alertsToQueue} Teams alerts.
              Each listed project uses the destination shown here. If a destination changes before delivery, nothing is sent and you review it again.</p>
            {review.warnings.map(text => <p key={text} className="font-medium">{text}</p>)}
            <ul className="max-h-52 divide-y overflow-auto rounded border">
              {review.projects.filter(p => p.ticketStatus === 'Ready' || p.teamsStatus === 'Ready').map(p => (
                <li key={p.projectId} className="flex justify-between gap-2 p-2">
                  <strong>{p.projectSlug}</strong>
                  <span className="text-right [overflow-wrap:anywhere]">
                    {[p.ticketStatus === 'Ready' && `Work item${p.destination ? ` in ${p.destination}` : ''}`, p.teamsStatus === 'Ready' && 'Teams'].filter(Boolean).join(' + ')}
                  </span>
                </li>
              ))}
            </ul>
            <div className="flex flex-wrap justify-end gap-2">
              <Button variant="outline" disabled={respond.isPending} onClick={() => setReview(null)}>Cancel</Button>
              <Button disabled={respond.isPending} onClick={() => respond.mutate(review)}>
                {respond.isPending ? 'Queuing…' : 'Queue response'}
              </Button>
            </div>
          </div>
        </Dialog>
      )}
    </div>
  )
}

const VEX_LABELS: Record<string, string> = { affected: 'Affected', not_affected: 'Not affected', under_investigation: 'Under investigation' }

/** What a VEX document says about the finding, and what reachability analysis found. */
function VexPill({ finding }: { finding: Finding }) {
  if (!finding.vexStatus) return null
  const label = VEX_LABELS[finding.vexStatus] ?? finding.vexStatus
  const unreachable = finding.vexStatus === 'not_affected' && finding.vexJustification === 'vulnerable_code_not_in_execute_path'
  return (
    <Badge
      variant="outline"
      title={`Reachability: ${finding.reachability ?? 'not analyzed'}${finding.vexJustification ? ` · ${finding.vexJustification}` : ''}`}
      className={
        finding.vexStatus === 'affected'
          ? 'border-red-200 bg-red-50 text-red-800'
          : finding.vexStatus === 'not_affected'
            ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
            : 'border-amber-200 bg-amber-50 text-amber-900'
      }
    >
      {label}{unreachable && ' (unreachable)'}
    </Badge>
  )
}

function ProjectImpact({ project }: { project: Project }) {
  return (
    <Card>
      <CardContent className="divide-y py-2 text-sm">
        <div className="flex flex-wrap items-center justify-between gap-2 py-3">
          <Link className="inline-flex items-center gap-1 font-semibold text-primary hover:underline" to={`/projects/${project.projectId}`}>
            {project.projectSlug} <ArrowUpRight className="size-4" />
          </Link>
          <VendorBadge project={project} />
          {project.vendorContactEmail && (
            <a className="text-xs text-primary underline" href={`mailto:${project.vendorContactEmail}`}>{project.vendorContactEmail}</a>
          )}
          <div className="flex flex-wrap gap-3 text-xs text-muted-foreground">
            <span className="[overflow-wrap:anywhere]">
              Ticket · {project.incidentTicket
                ? <TicketLink projectId={project.projectId} workItemId={project.incidentTicket} workItemUrl={project.incidentTicketUrl} />
                : [project.ticketStatus, project.destination ?? project.blockedReason].filter(Boolean).join(' · ')}
            </span>
            <span>Teams · {project.teamsStatus}</span>
          </div>
        </div>
        {project.packages.map(pkg => (
          <div key={pkg.packageId} className="flex flex-wrap items-center justify-between gap-3 py-3">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-xs">{pkg.ecosystem}:{pkg.name}@{pkg.version}</span>
              <Badge variant={pkg.isTransitive ? 'outline' : 'secondary'}>{pkg.isTransitive ? 'Transitive' : 'Direct'}</Badge>
            </div>
            <div className="space-y-1 text-xs">
              {pkg.findings.length === 0 && <span className="text-muted-foreground">Inventory match · verify exposure</span>}
              {pkg.findings.map(f => (
                <div key={f.id} className="flex flex-wrap items-center gap-2">
                  <ReferenceLinks id={f.externalId} />
                  <Badge variant="outline">{f.status}</Badge>
                  <VexPill finding={f} />
                  {f.workItemId && <TicketLink projectId={project.projectId} workItemId={f.workItemId} workItemUrl={f.workItemUrl} />}
                </div>
              ))}
            </div>
          </div>
        ))}
      </CardContent>
    </Card>
  )
}
